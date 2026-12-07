#include "core/ReferenceScanner.h"

#include "core/DbgAdapter.h"
#include <QCoreApplication>
#include <StringUtil.h>
#include <zydis_wrapper.h>
#include <algorithm>
#include <chrono>
#include <cstring>
#include <optional>
#include <unordered_map>

namespace
{
    constexpr duint kScanChunkSize = 256 * 1024;
    constexpr duint kFallbackPageSize = 0x1000;
    constexpr duint kMinStringAddress = 0x10000;
    constexpr size_t kMaxScanCacheEntries = 131072;
    constexpr size_t kBatchFlushCount = 512;
    constexpr auto kBatchFlushInterval = std::chrono::milliseconds(50);

    bool isPltSectionName(const QString & section)
    {
        return section == QLatin1String(".plt") || section.startsWith(QLatin1String(".plt."));
    }

    bool isAddressInRanges(const duint addr, const std::vector<std::pair<duint, duint>> & ranges)
    {
        return std::ranges::any_of(ranges, [addr](const auto & range)
        {
            return addr >= range.first && addr < range.second;
        });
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

    QString formatCallDisassembly(const ZydisFormatter & formatter,
                                  const ZydisDecodedInstruction & instr,
                                  const ZydisDecodedOperand* ops,
                                  const duint va,
                                  const QString & destLabel,
                                  const bool indirectMem)
    {
        if(instr.mnemonic == ZYDIS_MNEMONIC_CALL || instr.mnemonic == ZYDIS_MNEMONIC_JMP)
        {
            const QLatin1String mnem(instr.mnemonic == ZYDIS_MNEMONIC_CALL ? "call" : "jmp");
            if(indirectMem)
                return QStringLiteral("%1 qword ptr [%2]").arg(mnem, destLabel);
            return QStringLiteral("%1 %2").arg(mnem, destLabel);
        }
        return formatInstructionText(formatter, instr, ops, va);
    }

    void readScanChunk(DbgAdapter* adapter, const duint start, uint8_t* dest, const duint size)
    {
        if(size == 0)
            return;
        if(adapter->read(start, dest, size))
            return;

        // Fall back to page-by-page reads so an unreadable hole does not abort the whole chunk.
        std::memset(dest, 0xCC, static_cast<size_t>(size));
        duint off = 0;
        while(off < size)
        {
            const duint cur = start + off;
            const duint pageRem = kFallbackPageSize - (cur & (kFallbackPageSize - 1));
            const duint step = std::min<duint>(pageRem, size - off);
            if(!adapter->read(cur, dest + off, step))
                std::memset(dest + off, 0xCC, static_cast<size_t>(step));
            off += step;
        }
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
        if(op.mem.base == ZYDIS_REGISTER_RIP)
        {
            outAddr = va + instr.length + static_cast<duint>(op.mem.disp.value);
            return true;
        }
        if(op.mem.base == ZYDIS_REGISTER_NONE && op.mem.disp.has_displacement)
        {
            outAddr = static_cast<duint>(op.mem.disp.value);
            return true;
        }
        return false;
    }

    struct CachedCallTarget
    {
        duint destAddress = 0;
        QString label;
    };

    struct ModuleScanMeta
    {
        duint end = 0;
        QString name;
        bool hasSections = false;
        std::vector<std::pair<duint, duint>> pltRanges;
    };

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
        const ReferenceSearchKind /*kind*/,
        const ReferenceSearchScope scope,
        const duint anchorAddress,
        const duint anchorSize)
{
    if(!adapter || !adapter->isActive())
        return {};

    std::vector<ReferenceScanRange> ranges;

    if(scope == ReferenceSearchScope::CurrentRegion)
    {
        duint base = anchorAddress;
        duint size = anchorSize;
        if(size == 0)
        {
            if(anchorAddress == 0 || !adapter->getRange(anchorAddress, base, size) || size == 0)
                return {};
        }
        duint modBase = 0;
        adapter->modBaseFromAddr(base, modBase);
        QString modName = moduleDisplayName(adapter, base, true);
        if(modName.isEmpty())
            modName = ToPtrString(base);

        ReferenceScanRange r;
        r.base = base;
        r.size = size;
        r.moduleBase = modBase;
        r.moduleEnd = base + size;
        r.moduleName = std::move(modName);
        if(modBase != 0)
        {
            const QVector<DbgMemoryPage> pages = adapter->memoryPages(true);
            for(const DbgMemoryPage & page : pages)
            {
                if(page.moduleBase != modBase || page.size == 0)
                    continue;
                r.moduleEnd = std::max(r.moduleEnd, page.base + page.size);
                if(!page.section.isEmpty())
                    r.hasSectionHeaders = true;
                if(isPltSectionName(page.section))
                    r.pltRanges.emplace_back(page.base, page.base + page.size);
            }
        }
        ranges.push_back(std::move(r));
        return ranges;
    }

    duint targetModBase = 0;
    if(scope == ReferenceSearchScope::CurrentModule)
    {
        if(anchorAddress == 0 || !adapter->modBaseFromAddr(anchorAddress, targetModBase) || targetModBase == 0)
            return {};
    }

    const QVector<DbgMemoryPage> pages = adapter->memoryPages(true);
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
        meta.end = std::max(meta.end, page.base + page.size);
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

    for(const DbgMemoryPage & page : pages)
    {
        if(page.size == 0 || page.moduleBase == 0)
            continue;
        if(!page.perms.contains(QLatin1Char('r')) || !page.perms.contains(QLatin1Char('x')))
            continue;
        if(isPltSectionName(page.section))
            continue;

        const auto it = modMeta.find(page.moduleBase);
        if(it == modMeta.end())
            continue;

        ReferenceScanRange r;
        r.base = page.base;
        r.size = page.size;
        r.moduleBase = page.moduleBase;
        r.moduleEnd = it->second.end;
        r.moduleName = it->second.name;
        r.hasSectionHeaders = it->second.hasSections;
        r.pltRanges = it->second.pltRanges;
        ranges.push_back(std::move(r));
    }
    return ranges;
}

void scanReferences(DbgAdapter* adapter,
                    const ReferenceSearchKind kind,
                    const std::vector<ReferenceScanRange> & ranges,
                    const std::atomic<bool> & cancelled,
                    const ReferenceBatchCallback & onBatch)
{
    if(!adapter || ranges.empty())
    {
        if(onBatch && !cancelled.load(std::memory_order_relaxed))
            onBatch(100, {}, {});
        return;
    }

    duint totalBytes = 0;
    for(const auto & r : ranges)
        totalBytes += r.size;
    if(totalBytes == 0)
    {
        if(onBatch && !cancelled.load(std::memory_order_relaxed))
            onBatch(100, {}, {});
        return;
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
            if(DbgGetStringAt(target, strBuf) && strBuf[0] != '\0')
                it->second = QString::fromUtf8(strBuf);
        }
        return it->second;
    };

    duint prevModuleBase = 0;
    for(const ReferenceScanRange & range : ranges)
    {
        if(cancelled.load(std::memory_order_relaxed) || !adapter->isActive())
            return;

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
            if(cancelled.load(std::memory_order_relaxed) || !adapter->isActive())
                return;

            const duint chunkStart = range.base + offset;
            const duint remaining = range.size - offset;
            const duint readLen = std::min<duint>(remaining, kScanChunkSize + MAX_DISASM_BUFFER);
            const duint decodeLimit = std::min<duint>(remaining, kScanChunkSize);

            buffer.resize(static_cast<size_t>(readLen));
            readScanChunk(adapter, chunkStart, buffer.data(), readLen);

            duint i = 0;
            uint32_t instrCounter = 0;
            while(i < decodeLimit)
            {
                if((++instrCounter & 0x3FFu) == 0)
                {
                    if(cancelled.load(std::memory_order_relaxed) || !adapter->isActive())
                        return;
                    const duint done = std::min<duint>(scannedBytes + offset + i, totalBytes);
                    const int pct = static_cast<int>((done * 100) / totalBytes);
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
                                hasTarget = extractStaticMemoryAddress(instr, op, va, target);
                            }
                            else if(op.type == ZYDIS_OPERAND_TYPE_IMMEDIATE && !op.imm.is_relative)
                            {
                                target = static_cast<duint>(op.imm.value.u);
                                if(instr.operand_width > 0 && instr.operand_width < 64)
                                    target &= ((duint{1} << instr.operand_width) - 1);
                                hasTarget = true;
                            }

                            if(!hasTarget || target < kMinStringAddress)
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
                                    const duint done = std::min<duint>(scannedBytes + offset + i, totalBytes);
                                    const int pct = static_cast<int>((done * 100) / totalBytes);
                                    flush(std::min(pct, 99), range.moduleName, false);
                                }
                            }
                        }
                    }
                }
                else // IntermodularCalls
                {
                    if((instr.mnemonic == ZYDIS_MNEMONIC_CALL || instr.mnemonic == ZYDIS_MNEMONIC_JMP) &&
                            instr.operand_count_visible >= 1)
                    {
                        const ZydisDecodedOperand & op0 = ops[0];
                        if(op0.type == ZYDIS_OPERAND_TYPE_IMMEDIATE)
                        {
                            uint64_t target = 0;
                            if(ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&instr, &op0, va, &target)) && target >= kMinStringAddress)
                            {
                                const bool inPlt = isAddressInRanges(target, range.pltRanges);
                                const bool inOwnModule = range.moduleBase != 0 &&
                                                         target >= range.moduleBase && target < range.moduleEnd;

                                // Fast-path reject internal branches without locking the symbol table or demangling.
                                if(inPlt || !inOwnModule || !range.hasSectionHeaders)
                                {
                                    if(branchCache.size() >= kMaxScanCacheEntries)
                                        branchCache.clear();
                                    auto [it, inserted] = branchCache.try_emplace(target);
                                    if(inserted)
                                    {
                                        if(inPlt)
                                        {
                                            if(adapter->labelFromAddr(target, lblBuf, sizeof(lblBuf)) && lblBuf[0] != '\0')
                                                it->second = CachedCallTarget{target, QStringLiteral("<%1>").arg(QString::fromUtf8(lblBuf))};
                                        }
                                        else if(inOwnModule)
                                        {
                                            // Section-header-stripped binary: only match exact synthetic PLT labels.
                                            if(adapter->labelFromAddr(target, lblBuf, sizeof(lblBuf)) &&
                                                    std::strncmp(lblBuf, "JMP.&", 5) == 0)
                                                it->second = CachedCallTarget{target, QStringLiteral("<%1>").arg(QString::fromUtf8(lblBuf))};
                                        }
                                        else
                                        {
                                            duint targetMod = 0;
                                            if(adapter->modBaseFromAddr(target, targetMod) &&
                                                    targetMod != 0 && targetMod != range.moduleBase)
                                            {
                                                it->second = CachedCallTarget{target, formatCallDestination(adapter, target)};
                                            }
                                        }
                                    }
                                    if(it->second.has_value())
                                    {
                                        batch.push_back(makeCallMatch(
                                                            va, it->second->destAddress,
                                                            formatCallDisassembly(formatter, instr, ops, va, it->second->label, false),
                                                            range.moduleName, it->second->label));
                                    }
                                }
                            }
                        }
                        else if(op0.type == ZYDIS_OPERAND_TYPE_MEMORY)
                        {
                            duint gotAddr = 0;
                            if(extractStaticMemoryAddress(instr, op0, va, gotAddr) && gotAddr >= kMinStringAddress)
                            {
                                if(gotCallCache.size() >= kMaxScanCacheEntries)
                                    gotCallCache.clear();
                                auto [it, inserted] = gotCallCache.try_emplace(gotAddr);
                                if(inserted)
                                {
                                    duint resolved = 0;
                                    duint targetMod = 0;
                                    if(adapter->read(gotAddr, &resolved, sizeof(resolved)) && resolved != 0 &&
                                            adapter->modBaseFromAddr(resolved, targetMod) &&
                                            targetMod != 0 && targetMod != range.moduleBase)
                                    {
                                        it->second = CachedCallTarget{resolved, formatCallDestination(adapter, resolved)};
                                    }
                                    else if(adapter->labelFromAddr(gotAddr, lblBuf, sizeof(lblBuf)) && lblBuf[0] == '&')
                                    {
                                        it->second = CachedCallTarget{gotAddr, QStringLiteral("<%1>").arg(QString::fromUtf8(lblBuf))};
                                    }
                                }
                                if(it->second.has_value())
                                {
                                    batch.push_back(makeCallMatch(
                                                        va, it->second->destAddress,
                                                        formatCallDisassembly(formatter, instr, ops, va, it->second->label, true),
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
                        if(extractStaticMemoryAddress(instr, ops[1], va, gotAddr) && gotAddr >= kMinStringAddress)
                        {
                            if(movGotCache.size() >= kMaxScanCacheEntries)
                                movGotCache.clear();
                            auto [it, inserted] = movGotCache.try_emplace(gotAddr);
                            if(inserted)
                            {
                                duint resolved = 0;
                                duint targetMod = 0;
                                if(adapter->read(gotAddr, &resolved, sizeof(resolved)) && resolved != 0 &&
                                        adapter->isCodePtr(resolved) &&
                                        adapter->modBaseFromAddr(resolved, targetMod) &&
                                        targetMod != 0 && targetMod != range.moduleBase)
                                {
                                    it->second = CachedCallTarget{resolved, formatCallDestination(adapter, resolved)};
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
                        const duint done = std::min<duint>(scannedBytes + offset + i, totalBytes);
                        const int pct = static_cast<int>((done * 100) / totalBytes);
                        flush(std::min(pct, 99), range.moduleName, false);
                    }
                }

                i += instr.length;
            }

            offset += i;
        }

        scannedBytes += range.size;
        const int pct = static_cast<int>((std::min<duint>(scannedBytes, totalBytes) * 100) / totalBytes);
        flush(std::min(pct, 99), range.moduleName, false);
    }

    if(!cancelled.load(std::memory_order_relaxed))
        flush(100, {}, true);
}
