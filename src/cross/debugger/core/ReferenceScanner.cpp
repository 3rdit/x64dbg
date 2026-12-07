#include "core/ReferenceScanner.h"

#include "core/DbgAdapter.h"
#include <QCoreApplication>
#include <StringUtil.h>
#include <zydis_wrapper.h>
#include <algorithm>
#include <chrono>
#include <cstring>
#include <limits>
#include <optional>
#include <unordered_map>

namespace
{
    constexpr duint kScanChunkSize = 256 * 1024;
    constexpr duint kFallbackPageSize = 0x1000;
    constexpr duint kMinValidAddress = 0x10000;
    constexpr size_t kMaxScanCacheEntries = 131072;
    constexpr size_t kBatchFlushCount = 512;
    constexpr auto kBatchFlushInterval = std::chrono::milliseconds(50);

    bool isPltSectionName(const QString & section)
    {
        return section == QLatin1String(".plt") ||
               section.startsWith(QLatin1String(".plt.")) ||
               section == QLatin1String(".iplt");
    }

    void coalesceRanges(std::vector<std::pair<duint, duint>> & ranges)
    {
        if(ranges.size() < 2)
            return;
        std::ranges::sort(ranges);
        size_t out = 0;
        for(size_t i = 1; i < ranges.size(); ++i)
        {
            if(ranges[i].first <= ranges[out].second)
                ranges[out].second = std::max(ranges[out].second, ranges[i].second);
            else
                ranges[++out] = ranges[i];
        }
        ranges.resize(out + 1);
    }

    bool isAddressInRanges(const duint addr, const std::vector<std::pair<duint, duint>> & ranges)
    {
        return std::ranges::any_of(ranges, [addr](const auto & range)
        {
            return addr >= range.first && addr < range.second;
        });
    }

    std::vector<std::pair<duint, duint>> subtractRanges(const duint base, const duint size,
            const std::vector<std::pair<duint, duint>> & exclude)
    {
        std::vector<std::pair<duint, duint>> result;
        if(size == 0 || base > std::numeric_limits<duint>::max() - size)
            return result;
        const duint end = base + size;
        if(exclude.empty())
        {
            result.emplace_back(base, end);
            return result;
        }
        duint cur = base;
        for(const auto & [exStart, exEnd] : exclude)
        {
            if(exEnd <= cur)
                continue;
            if(exStart >= end)
                break;
            if(exStart > cur)
                result.emplace_back(cur, exStart);
            cur = std::min(end, exEnd);
            if(cur >= end)
                break;
        }
        if(cur < end)
            result.emplace_back(cur, end);
        return result;
    }

    QString moduleDisplayName(DbgAdapter* adapter, const duint addr, const bool withExtension)
    {
        if(!adapter || addr == 0)
            return {};
        char nameBuf[MAX_MODULE_SIZE] = {};
        if(adapter->modNameFromAddr(addr, nameBuf, sizeof(nameBuf), withExtension) && nameBuf[0] != '\0')
            return QString::fromUtf8(nameBuf);
        return {};
    }

    QString formatCallDestination(DbgAdapter* adapter, const duint target)
    {
        DbgSymbolInfo sym;
        if(adapter && adapter->symbolFromAddr(target, sym) && !sym.name.isEmpty())
        {
            const QString label = sym.offset == 0
                                  ? sym.name
                                  : QStringLiteral("%1+%2").arg(sym.name, ToHexString(sym.offset));
            if(sym.isPltStub)
                return QStringLiteral("<%1>").arg(label);
            if(!sym.moduleName.isEmpty())
                return QStringLiteral("<%1.%2>").arg(sym.moduleName, label);
            return QStringLiteral("<%1>").arg(label);
        }

        const QString mod = moduleDisplayName(adapter, target, false);
        if(!mod.isEmpty())
            return QStringLiteral("%1.%2").arg(mod, ToPtrString(target));
        return ToPtrString(target);
    }

    QString formatInstructionText(const ZydisFormatter & formatter,
                                  const ZydisDecodedInstruction & instr,
                                  const ZydisDecodedOperand* ops,
                                  const duint va)
    {
        char buf[160] = {};
        if(!ZYAN_SUCCESS(ZydisFormatterFormatInstruction(
                             &formatter, &instr, ops, instr.operand_count_visible,
                             buf, sizeof(buf), va, nullptr)))
            return QStringLiteral("???");
        return QString::fromLatin1(buf);
    }

    QString formatCallDisassembly(const ZydisDecodedInstruction & instr,
                                  const QString & targetLabel,
                                  const bool indirectMem)
    {
        QString prefix;
        if((instr.attributes & ZYDIS_ATTRIB_HAS_BND) != 0)
            prefix = QStringLiteral("bnd ");
        else if((instr.attributes & ZYDIS_ATTRIB_HAS_NOTRACK) != 0)
            prefix = QStringLiteral("notrack ");

        const char* mnemRaw = ZydisMnemonicGetString(instr.mnemonic);
        const QLatin1String mnem(mnemRaw ? mnemRaw : "call");
        if(indirectMem)
            return QStringLiteral("%1%2 qword ptr [%3]").arg(prefix, mnem, targetLabel);
        return QStringLiteral("%1%2 %3").arg(prefix, mnem, targetLabel);
    }

    bool isUnresolvedLazyGotTarget(DbgAdapter* adapter, const duint target)
    {
        duint rangeBase = 0;
        duint rangeSize = 0;
        if(!adapter->getRange(target, rangeBase, rangeSize) ||
                target < rangeBase || target - rangeBase >= rangeSize)
            return false;

        uint8_t bytes[24] = {};
        const auto avail = static_cast<size_t>(std::min<duint>(sizeof(bytes), rangeSize - (target - rangeBase)));
        if(avail < 4 || !adapter->read(target, bytes, avail))
            return false;

        ZydisDecoder decoder;
        ZydisDecoderInit(&decoder, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);
        size_t offset = 0;
        ZydisDecodedInstruction instr{};
        ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
        auto next = [&]
        {
            if(offset >= avail || !ZYAN_SUCCESS(ZydisDecoderDecodeFull(&decoder, bytes + offset, avail - offset, &instr, ops)) || !instr.length)
                return false;
            offset += instr.length;
            return true;
        };
        if(!next() || (instr.mnemonic == ZYDIS_MNEMONIC_ENDBR64 && !next()))
            return false;
        if(instr.mnemonic != ZYDIS_MNEMONIC_PUSH || instr.operand_count_visible < 1 || ops[0].type != ZYDIS_OPERAND_TYPE_IMMEDIATE)
            return false;
        return next() && instr.mnemonic == ZYDIS_MNEMONIC_JMP;
    }

    bool readScanChunk(DbgAdapter* adapter, const duint start, uint8_t* dest, const duint size,
                       const std::atomic<bool> & cancelled, const uint64_t expectedGeneration)
    {
        if(size == 0)
            return true;
        if(adapter->read(start, dest, size))
            return true;

        // Fall back to page-by-page reads so an unreadable hole does not abort the whole chunk.
        std::memset(dest, 0xCC, static_cast<size_t>(size));
        duint off = 0;
        while(off < size)
        {
            if(cancelled.load(std::memory_order_relaxed) ||
                    !adapter->isActive() || adapter->sessionGeneration() != expectedGeneration)
                return false;
            const duint cur = start + off;
            const duint pageRem = kFallbackPageSize - (cur & (kFallbackPageSize - 1));
            const duint step = std::min<duint>(pageRem, size - off);
            if(!adapter->read(cur, dest + off, step))
                std::memset(dest + off, 0xCC, static_cast<size_t>(step));
            off += step;
        }
        return true;
    }

    bool extractStaticMemoryAddress(const ZydisDecodedInstruction & instr,
                                    const ZydisDecodedOperand & op,
                                    const duint va,
                                    duint & outAddr)
    {
        if(op.type != ZYDIS_OPERAND_TYPE_MEMORY)
            return false;
        if(op.mem.segment == ZYDIS_REGISTER_FS || op.mem.segment == ZYDIS_REGISTER_GS)
            return false;
        if(op.mem.index != ZYDIS_REGISTER_NONE)
            return false;
        if(op.mem.base != ZYDIS_REGISTER_RIP && op.mem.base != ZYDIS_REGISTER_EIP &&
                !(op.mem.base == ZYDIS_REGISTER_NONE && op.mem.disp.has_displacement))
            return false;
        uint64_t calc = 0;
        if(!ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&instr, &op, va, &calc)))
            return false;
        outAddr = static_cast<duint>(calc);
        return true;
    }

    bool extractIndexedStringDisplacement(const ZydisDecodedOperand & op, duint & outAddr)
    {
        if(op.type != ZYDIS_OPERAND_TYPE_MEMORY || !op.mem.disp.has_displacement)
            return false;
        if(op.mem.segment == ZYDIS_REGISTER_FS || op.mem.segment == ZYDIS_REGISTER_GS)
            return false;
        if(op.mem.base == ZYDIS_REGISTER_RSP || op.mem.base == ZYDIS_REGISTER_ESP ||
                op.mem.base == ZYDIS_REGISTER_RBP || op.mem.base == ZYDIS_REGISTER_EBP ||
                op.mem.base == ZYDIS_REGISTER_RIP || op.mem.base == ZYDIS_REGISTER_EIP)
            return false;
        if(op.mem.disp.value < static_cast<int64_t>(kMinValidAddress) || op.mem.disp.value > 0x7FFFFFFF)
            return false;
        outAddr = static_cast<duint>(op.mem.disp.value);
        return true;
    }

    struct CachedCallTarget
    {
        duint destAddress = 0;
        QString label;
        QString disasmLabel;
    };

    struct ModuleScanMeta
    {
        QString name;
        bool hasSections = false;
        std::vector<std::pair<duint, duint>> moduleRanges;
        std::vector<std::pair<duint, duint>> pltRanges;
    };

    void appendPltSymbolsToRanges(DbgAdapter* adapter, const duint modBase,
                                  std::vector<std::pair<duint, duint>> & pltRanges)
    {
        const auto syms = adapter->moduleSymbols(modBase);
        for(const auto & sym : syms)
        {
            if(sym.kind != ElfBugSymbol_PltStub || sym.address == 0)
                continue;
            const duint len = sym.size > 0 ? sym.size : 1;
            if(sym.address <= std::numeric_limits<duint>::max() - len)
                pltRanges.emplace_back(sym.address, sym.address + len);
        }
        coalesceRanges(pltRanges);
    }

    ReferenceMatch makeStringMatch(const duint va, const duint target,
                                   QString disasm, const QString & module, const QString & str)
    {
        ReferenceMatch m;
        m.address = va;
        m.targetAddress = target;
        m.addressText = ToPtrString(va);
        m.targetAddressText = ToPtrString(target);
        m.disasm = std::move(disasm);
        m.module = module;
        m.info = str;
        return m;
    }

    ReferenceMatch makeCallMatch(const duint va, const duint target,
                                 QString disasm, const QString & module, const QString & dest)
    {
        ReferenceMatch m;
        m.address = va;
        m.targetAddress = target;
        m.addressText = ToPtrString(va);
        m.disasm = std::move(disasm);
        m.module = module;
        m.info = dest;
        return m;
    }

    int computePercent(const duint done, const duint total)
    {
        if(total == 0)
            return 100;
        const double ratio = (static_cast<double>(std::min(done, total)) * 100.0) / static_cast<double>(total);
        return std::clamp(static_cast<int>(ratio), 0, 100);
    }
}

QString referenceSearchTitle(DbgAdapter* adapter, const ReferenceSearchKind kind,
                             const ReferenceSearchScope scope, const duint anchorAddress)
{
    QString baseName = (kind == ReferenceSearchKind::StringReferences)
                       ? QCoreApplication::translate("ReferenceView", "Strings")
                       : QCoreApplication::translate("ReferenceView", "Calls");

    switch(scope)
    {
    case ReferenceSearchScope::CurrentRegion:
    {
        duint regBase = 0;
        duint regSize = 0;
        const duint displayBase = (adapter && anchorAddress != 0 && adapter->getRange(anchorAddress, regBase, regSize))
                                  ? regBase : anchorAddress;
        const QString mod = moduleDisplayName(adapter, anchorAddress, true);
        if(!mod.isEmpty())
            return QCoreApplication::translate("ReferenceView", "%1 (Region %2)").arg(baseName, mod);
        return QCoreApplication::translate("ReferenceView", "%1 (Region %2)").arg(baseName, ToPtrString(displayBase));
    }
    case ReferenceSearchScope::CurrentModule:
    {
        const QString mod = moduleDisplayName(adapter, anchorAddress, true);
        if(!mod.isEmpty())
            return QStringLiteral("%1 (%2)").arg(baseName, mod);
        return QStringLiteral("%1 (%2)").arg(baseName, ToPtrString(anchorAddress));
    }
    case ReferenceSearchScope::UserModules:
        return QCoreApplication::translate("ReferenceView", "%1 (User Modules)").arg(baseName);
    case ReferenceSearchScope::AllModules:
        return QCoreApplication::translate("ReferenceView", "%1 (All Modules)").arg(baseName);
    }
    return baseName;
}

std::vector<ReferenceScanRange> collectReferenceScanRanges(DbgAdapter* adapter,
        const ReferenceSearchKind kind,
        const ReferenceSearchScope scope,
        const duint anchorAddress,
        const duint anchorSize,
        const std::atomic<bool> & cancelled,
        const uint64_t expectedGeneration)
{
    auto stillValid = [&]()
    {
        return adapter && adapter->isActive() &&
               adapter->sessionGeneration() == expectedGeneration &&
               !cancelled.load(std::memory_order_relaxed);
    };

    if(!stillValid())
        return {};

    std::vector<ReferenceScanRange> ranges;

    if(scope == ReferenceSearchScope::CurrentRegion)
    {
        if(anchorAddress == 0 || anchorSize > std::numeric_limits<duint>::max() - anchorAddress)
            return {};

        // For IntermodularCalls (or if a running target needs a map refresh), resolve images/sections first.
        QVector<DbgMemoryPage> pages;
        if(kind == ReferenceSearchKind::IntermodularCalls)
        {
            pages = adapter->memoryPages(true);
            if(!stillValid())
                return {};
        }

        duint base = anchorAddress;
        duint size = anchorSize;
        if(size == 0)
        {
            if(!adapter->getRange(anchorAddress, base, size) || size == 0)
            {
                if(kind == ReferenceSearchKind::StringReferences && !adapter->isPaused())
                {
                    (void)adapter->memoryPages(false);
                    if(!stillValid() || !adapter->getRange(anchorAddress, base, size) || size == 0)
                        return {};
                }
                else
                {
                    return {};
                }
            }
        }
        if(base == 0 || size > std::numeric_limits<duint>::max() - base)
            return {};
        if(!adapter->isValidPtr(base) || !adapter->isCodePtr(base))
            return {};

        duint modBase = 0;
        adapter->modBaseFromAddr(base, modBase);
        QString modName = moduleDisplayName(adapter, base, true);
        if(modName.isEmpty())
            modName = ToPtrString(base);

        std::vector<std::pair<duint, duint>> moduleRanges;
        std::vector<std::pair<duint, duint>> pltRanges;
        if(kind == ReferenceSearchKind::IntermodularCalls)
        {
            bool hasSections = false;
            if(modBase != 0)
            {
                for(const DbgMemoryPage & page : pages)
                {
                    if(page.moduleBase != modBase || page.size == 0)
                        continue;
                    moduleRanges.emplace_back(page.base, page.base + page.size);
                    if(!page.section.isEmpty())
                        hasSections = true;
                    if(isPltSectionName(page.section))
                        pltRanges.emplace_back(page.base, page.base + page.size);
                }
                coalesceRanges(moduleRanges);
                coalesceRanges(pltRanges);
                if(!hasSections)
                    appendPltSymbolsToRanges(adapter, modBase, pltRanges);
            }
            if(moduleRanges.empty())
                moduleRanges.emplace_back(base, base + size);
        }

        // Subtract PLT sections/stubs so CurrentRegion IntermodularCalls never emits stub jumps as callers.
        const auto spans = (kind == ReferenceSearchKind::IntermodularCalls)
                           ? subtractRanges(base, size, pltRanges)
        : std::vector<std::pair<duint, duint>> {{base, base + size}};
        for(const auto & [spanStart, spanEnd] : spans)
        {
            ReferenceScanRange r;
            r.base = spanStart;
            r.size = spanEnd - spanStart;
            r.moduleBase = modBase;
            r.moduleName = modName;
            r.moduleRanges = moduleRanges;
            r.pltRanges = pltRanges;
            ranges.push_back(std::move(r));
        }
        return ranges;
    }

    // Refresh maps and resolve ELF images/sections BEFORE looking up CurrentModule so running targets stay fresh.
    const QVector<DbgMemoryPage> pages = adapter->memoryPages(true);
    if(!stillValid())
        return {};

    duint targetModBase = 0;
    if(scope == ReferenceSearchScope::CurrentModule)
    {
        if(anchorAddress == 0 || !adapter->modBaseFromAddr(anchorAddress, targetModBase) || targetModBase == 0)
            return {};
    }

    std::unordered_map<duint, ModuleScanMeta> modMeta;
    for(const DbgMemoryPage & page : pages)
    {
        if(page.size == 0 || page.moduleBase == 0)
            continue;
        if(scope == ReferenceSearchScope::CurrentModule && page.moduleBase != targetModBase)
            continue;
        if(scope == ReferenceSearchScope::UserModules && page.party != ElfBugParty_User)
            continue;

        ModuleScanMeta & meta = modMeta[page.moduleBase];
        meta.moduleRanges.emplace_back(page.base, page.base + page.size);
        if(!page.section.isEmpty())
            meta.hasSections = true;
        if(isPltSectionName(page.section))
            meta.pltRanges.emplace_back(page.base, page.base + page.size);
        if(meta.name.isEmpty())
        {
            meta.name = moduleDisplayName(adapter, page.moduleBase, true);
            if(meta.name.isEmpty())
                meta.name = ToPtrString(page.moduleBase);
        }
    }

    for(auto & [modBase, meta] : modMeta)
    {
        coalesceRanges(meta.moduleRanges);
        coalesceRanges(meta.pltRanges);
        if(kind == ReferenceSearchKind::IntermodularCalls && !meta.hasSections)
        {
            if(!stillValid())
                return {};
            appendPltSymbolsToRanges(adapter, modBase, meta.pltRanges);
        }
    }

    for(const DbgMemoryPage & page : pages)
    {
        if(page.size == 0 || page.moduleBase == 0)
            continue;
        if(!page.executableCode)
            continue;
        if(isPltSectionName(page.section))
            continue;

        const auto it = modMeta.find(page.moduleBase);
        if(it == modMeta.end())
            continue;

        const auto spans = (kind == ReferenceSearchKind::IntermodularCalls && !it->second.hasSections && !it->second.pltRanges.empty())
                           ? subtractRanges(page.base, page.size, it->second.pltRanges)
        : std::vector<std::pair<duint, duint>> {{page.base, page.base + page.size}};
        for(const auto & [spanStart, spanEnd] : spans)
        {
            ReferenceScanRange r;
            r.base = spanStart;
            r.size = spanEnd - spanStart;
            r.moduleBase = page.moduleBase;
            r.moduleName = it->second.name;
            r.moduleRanges = it->second.moduleRanges;
            r.pltRanges = it->second.pltRanges;
            ranges.push_back(std::move(r));
        }
    }
    return ranges;
}

ReferenceScanStatus scanReferences(DbgAdapter* adapter,
                                   const ReferenceSearchKind kind,
                                   const std::vector<ReferenceScanRange> & ranges,
                                   const std::atomic<bool> & cancelled,
                                   const uint64_t expectedGeneration,
                                   const ReferenceBatchCallback & onBatch)
{
    auto sessionValid = [&]()
    {
        return adapter && adapter->isActive() && adapter->sessionGeneration() == expectedGeneration;
    };

    if(cancelled.load(std::memory_order_relaxed))
        return ReferenceScanStatus::Cancelled;
    if(!sessionValid())
        return ReferenceScanStatus::Aborted;

    if(ranges.empty())
    {
        if(onBatch)
            onBatch(100, {}, {});
        return ReferenceScanStatus::Completed;
    }

    duint totalBytes = 0;
    for(const auto & r : ranges)
    {
        if(totalBytes > std::numeric_limits<duint>::max() - r.size)
            totalBytes = std::numeric_limits<duint>::max();
        else
            totalBytes += r.size;
    }
    if(totalBytes == 0)
    {
        if(onBatch)
            onBatch(100, {}, {});
        return ReferenceScanStatus::Completed;
    }

    ZydisDecoder decoder;
    ZydisDecoderInit(&decoder, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);
    ZydisFormatter formatter;
    ZydisFormatterInit(&formatter, ZYDIS_FORMATTER_STYLE_INTEL);
    ZydisFormatterSetProperty(&formatter, ZYDIS_FORMATTER_PROP_FORCE_SIZE, ZYAN_FALSE);
    ZydisFormatterSetProperty(&formatter, ZYDIS_FORMATTER_PROP_HEX_PREFIX, reinterpret_cast<ZyanUPointer>(""));

    std::vector<uint8_t> buffer;
    buffer.reserve(static_cast<size_t>(kScanChunkSize + MAX_DISASM_BUFFER));

    std::unordered_map<duint, std::optional<QString>> stringCache;
    std::unordered_map<duint, std::optional<CachedCallTarget>> branchCache;
    std::unordered_map<duint, std::optional<CachedCallTarget>> gotCallCache;
    std::unordered_map<duint, std::optional<CachedCallTarget>> movGotCache;

    char strBuf[MAX_STRING_SIZE];
    char lblBuf[MAX_LABEL_SIZE];
    std::vector<ReferenceMatch> batch;
    batch.reserve(kBatchFlushCount);

    duint scannedBytes = 0;
    int lastPercent = -1;
    auto lastFlush = std::chrono::steady_clock::now();

    auto flush = [&](const int percent, const QString & taskName, const bool force)
    {
        if(!onBatch)
            return;
        const auto now = std::chrono::steady_clock::now();
        if(!force && batch.size() < kBatchFlushCount &&
                (now - lastFlush) < kBatchFlushInterval &&
                (percent < lastPercent + 2 || (now - lastFlush) < std::chrono::milliseconds(30)))
            return;
        if(!force && batch.empty() && percent == lastPercent)
            return;

        onBatch(percent, taskName, std::move(batch));
        batch.clear();
        batch.reserve(kBatchFlushCount);
        lastPercent = percent;
        lastFlush = now;
    };

    auto lookupString = [&](const duint target) -> const std::optional<QString> &
    {
        if(stringCache.size() >= kMaxScanCacheEntries)
            stringCache.clear();
        auto [it, inserted] = stringCache.try_emplace(target);
        if(inserted)
        {
            if(DbgGetStringAt(adapter, target, strBuf) && strBuf[0] != '\0')
                it->second = QString::fromUtf8(strBuf);
        }
        return it->second;
    };

    duint prevModuleBase = 0;
    for(const ReferenceScanRange & range : ranges)
    {
        if(cancelled.load(std::memory_order_relaxed))
            return ReferenceScanStatus::Cancelled;
        if(!sessionValid())
            return ReferenceScanStatus::Aborted;

        if(range.moduleBase != prevModuleBase)
        {
            branchCache.clear();
            gotCallCache.clear();
            movGotCache.clear();
            prevModuleBase = range.moduleBase;
        }

        duint offset = 0;
        while(offset < range.size)
        {
            if(cancelled.load(std::memory_order_relaxed))
                return ReferenceScanStatus::Cancelled;
            if(!sessionValid())
                return ReferenceScanStatus::Aborted;

            const duint chunkStart = range.base + offset;
            const duint remaining = range.size - offset;
            const duint readLen = std::min<duint>(remaining, kScanChunkSize + MAX_DISASM_BUFFER);
            const duint decodeLimit = std::min<duint>(remaining, kScanChunkSize);

            buffer.resize(static_cast<size_t>(readLen));
            if(!readScanChunk(adapter, chunkStart, buffer.data(), readLen, cancelled, expectedGeneration))
                return cancelled.load(std::memory_order_relaxed) ? ReferenceScanStatus::Cancelled : ReferenceScanStatus::Aborted;

            duint i = 0;
            uint32_t instrCounter = 0;
            while(i < decodeLimit)
            {
                if((++instrCounter & 0x3FFu) == 0)
                {
                    if(cancelled.load(std::memory_order_relaxed))
                        return ReferenceScanStatus::Cancelled;
                    if(!sessionValid())
                        return ReferenceScanStatus::Aborted;
                    const int pct = computePercent(scannedBytes + offset + i, totalBytes);
                    flush(std::min(pct, 99), range.moduleName, false);
                }

                const duint va = chunkStart + i;
                const auto maxLen = static_cast<size_t>(std::min<duint>(MAX_DISASM_BUFFER, readLen - i));
                ZydisDecodedInstruction instr{};
                ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
                if(!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&decoder, buffer.data() + i, maxLen, &instr, ops)) ||
                        instr.length == 0)
                {
                    ++i;
                    continue;
                }

                if(kind == ReferenceSearchKind::StringReferences)
                {
                    if(instr.meta.branch_type == ZYDIS_BRANCH_TYPE_NONE &&
                            instr.mnemonic != ZYDIS_MNEMONIC_NOP &&
                            instr.mnemonic != ZYDIS_MNEMONIC_INT3)
                    {
                        duint prevTarget = 0;
                        bool hasPrevTarget = false;
                        QString formattedDisasm;
                        for(uint8_t opIdx = 0; opIdx < instr.operand_count_visible; ++opIdx)
                        {
                            const ZydisDecodedOperand & op = ops[opIdx];
                            duint target = 0;
                            bool hasTarget = false;

                            if(op.type == ZYDIS_OPERAND_TYPE_MEMORY)
                            {
                                hasTarget = extractStaticMemoryAddress(instr, op, va, target) ||
                                            extractIndexedStringDisplacement(op, target);
                            }
                            else if(op.type == ZYDIS_OPERAND_TYPE_IMMEDIATE && !op.imm.is_relative && op.size >= 32)
                            {
                                target = static_cast<duint>(op.imm.value.u);
                                if(instr.operand_width == 32)
                                    target &= 0xFFFFFFFFu;
                                hasTarget = true;
                            }

                            if(!hasTarget || target < kMinValidAddress || static_cast<dsint>(target) < 0)
                                continue;
                            if(hasPrevTarget && target == prevTarget)
                                continue;
                            prevTarget = target;
                            hasPrevTarget = true;

                            const auto & found = lookupString(target);
                            if(found.has_value())
                            {
                                if(formattedDisasm.isEmpty())
                                    formattedDisasm = formatInstructionText(formatter, instr, ops, va);
                                batch.push_back(makeStringMatch(va, target, formattedDisasm, range.moduleName, *found));
                                if(batch.size() >= kBatchFlushCount)
                                {
                                    const int pct = computePercent(scannedBytes + offset + i, totalBytes);
                                    flush(std::min(pct, 99), range.moduleName, false);
                                }
                            }
                        }
                    }
                }
                else // IntermodularCalls
                {
                    if((instr.mnemonic == ZYDIS_MNEMONIC_CALL || instr.mnemonic == ZYDIS_MNEMONIC_JMP ||
                            instr.meta.category == ZYDIS_CATEGORY_COND_BR) &&
                            instr.meta.branch_type != ZYDIS_BRANCH_TYPE_FAR &&
                            instr.operand_count_visible >= 1)
                    {
                        const ZydisDecodedOperand & op0 = ops[0];
                        if(op0.type == ZYDIS_OPERAND_TYPE_IMMEDIATE)
                        {
                            uint64_t target = 0;
                            if(ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&instr, &op0, va, &target)) &&
                                    target >= kMinValidAddress && static_cast<dsint>(target) >= 0)
                            {
                                const bool inPlt = isAddressInRanges(target, range.pltRanges);
                                const bool inOwnModule = !range.moduleRanges.empty() &&
                                                         isAddressInRanges(target, range.moduleRanges);

                                // Fast-path reject internal branches without locking the symbol table or demangling.
                                if(inPlt || !inOwnModule)
                                {
                                    if(branchCache.size() >= kMaxScanCacheEntries)
                                        branchCache.clear();
                                    auto [it, inserted] = branchCache.try_emplace(target);
                                    if(inserted)
                                    {
                                        if(inPlt)
                                        {
                                            if(adapter->labelFromAddr(target, lblBuf, sizeof(lblBuf)) && lblBuf[0] != '\0')
                                            {
                                                const QString lbl = QStringLiteral("<%1>").arg(QString::fromUtf8(lblBuf));
                                                it->second = CachedCallTarget{target, lbl, lbl};
                                            }
                                        }
                                        else
                                        {
                                            duint targetMod = 0;
                                            if(adapter->isCodePtr(target) &&
                                                    adapter->modBaseFromAddr(target, targetMod) &&
                                                    targetMod != 0 && targetMod != range.moduleBase)
                                            {
                                                const QString lbl = formatCallDestination(adapter, target);
                                                it->second = CachedCallTarget{target, lbl, lbl};
                                            }
                                        }
                                    }
                                    if(it->second.has_value())
                                    {
                                        batch.push_back(makeCallMatch(
                                                            va, it->second->destAddress,
                                                            formatCallDisassembly(instr, it->second->disasmLabel, false),
                                                            range.moduleName, it->second->label));
                                    }
                                }
                            }
                        }
                        else if((instr.mnemonic == ZYDIS_MNEMONIC_CALL || instr.mnemonic == ZYDIS_MNEMONIC_JMP) &&
                                op0.type == ZYDIS_OPERAND_TYPE_MEMORY && op0.size == 64)
                        {
                            duint gotAddr = 0;
                            if(extractStaticMemoryAddress(instr, op0, va, gotAddr) &&
                                    gotAddr >= kMinValidAddress && static_cast<dsint>(gotAddr) >= 0)
                            {
                                if(gotCallCache.size() >= kMaxScanCacheEntries)
                                    gotCallCache.clear();
                                auto [it, inserted] = gotCallCache.try_emplace(gotAddr);
                                if(inserted)
                                {
                                    duint resolved = 0;
                                    const bool readOk = adapter->isValidPtr(gotAddr) &&
                                                        adapter->read(gotAddr, &resolved, sizeof(resolved));
                                    if(readOk && resolved != 0 && adapter->isCodePtr(resolved))
                                    {
                                        duint targetMod = 0;
                                        if(adapter->modBaseFromAddr(resolved, targetMod) && targetMod != 0)
                                        {
                                            if(targetMod != range.moduleBase)
                                            {
                                                const QString destLbl = formatCallDestination(adapter, resolved);
                                                const QString slotLbl = (adapter->labelFromAddr(gotAddr, lblBuf, sizeof(lblBuf)) && lblBuf[0] == '&')
                                                                        ? QStringLiteral("<%1>").arg(QString::fromUtf8(lblBuf))
                                                                        : ToPtrString(gotAddr);
                                                it->second = CachedCallTarget{resolved, destLbl, slotLbl};
                                            }
                                            else if(isUnresolvedLazyGotTarget(adapter, resolved) &&
                                                    adapter->labelFromAddr(gotAddr, lblBuf, sizeof(lblBuf)) &&
                                                    lblBuf[0] == '&')
                                            {
                                                const QString slotLbl = QStringLiteral("<%1>").arg(QString::fromUtf8(lblBuf));
                                                it->second = CachedCallTarget{gotAddr, slotLbl, slotLbl};
                                            }
                                        }
                                    }
                                    else if(readOk && (resolved == 0 || !adapter->isValidPtr(resolved)) &&
                                            adapter->labelFromAddr(gotAddr, lblBuf, sizeof(lblBuf)) &&
                                            lblBuf[0] == '&')
                                    {
                                        const QString slotLbl = QStringLiteral("<%1>").arg(QString::fromUtf8(lblBuf));
                                        it->second = CachedCallTarget{gotAddr, slotLbl, slotLbl};
                                    }
                                }
                                if(it->second.has_value())
                                {
                                    batch.push_back(makeCallMatch(
                                                        va, it->second->destAddress,
                                                        formatCallDisassembly(instr, it->second->disasmLabel, true),
                                                        range.moduleName, it->second->label));
                                }
                            }
                        }
                    }
                    else if(instr.mnemonic == ZYDIS_MNEMONIC_MOV &&
                            instr.operand_count_visible >= 2 &&
                            ops[1].type == ZYDIS_OPERAND_TYPE_MEMORY &&
                            ops[1].size == 64)
                    {
                        duint gotAddr = 0;
                        if(extractStaticMemoryAddress(instr, ops[1], va, gotAddr) &&
                                gotAddr >= kMinValidAddress && static_cast<dsint>(gotAddr) >= 0)
                        {
                            if(movGotCache.size() >= kMaxScanCacheEntries)
                                movGotCache.clear();
                            auto [it, inserted] = movGotCache.try_emplace(gotAddr);
                            if(inserted)
                            {
                                duint resolved = 0;
                                duint targetMod = 0;
                                if(adapter->isValidPtr(gotAddr) &&
                                        adapter->read(gotAddr, &resolved, sizeof(resolved)) && resolved != 0 &&
                                        adapter->isCodePtr(resolved) &&
                                        adapter->modBaseFromAddr(resolved, targetMod) &&
                                        targetMod != 0 && targetMod != range.moduleBase)
                                {
                                    const QString lbl = formatCallDestination(adapter, resolved);
                                    it->second = CachedCallTarget{resolved, lbl, lbl};
                                }
                            }
                            if(it->second.has_value())
                            {
                                batch.push_back(makeCallMatch(
                                                    va, it->second->destAddress,
                                                    formatInstructionText(formatter, instr, ops, va),
                                                    range.moduleName, it->second->label));
                            }
                        }
                    }

                    if(batch.size() >= kBatchFlushCount)
                    {
                        const int pct = computePercent(scannedBytes + offset + i, totalBytes);
                        flush(std::min(pct, 99), range.moduleName, false);
                    }
                }

                i += instr.length;
            }

            offset += i;
        }

        scannedBytes += range.size;
        const int pct = computePercent(scannedBytes, totalBytes);
        flush(std::min(pct, 99), range.moduleName, false);
    }

    if(cancelled.load(std::memory_order_relaxed))
        return ReferenceScanStatus::Cancelled;
    if(!sessionValid())
        return ReferenceScanStatus::Aborted;

    flush(100, {}, true);
    return ReferenceScanStatus::Completed;
}
