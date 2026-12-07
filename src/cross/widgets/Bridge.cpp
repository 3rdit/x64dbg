
#include <algorithm>
#include <atomic>
#include <cctype>
#include <charconv>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>
#include <QGuiApplication>
#include <QClipboard>
#include <QThread>
#include <QCoreApplication>

#include "Bridge.h"
#include "Configuration.h"
#include "Types.h"
#include <zydis_wrapper.h>

struct InvalidMemoryProvider : MemoryProvider
{
    bool read(duint addr, void* dest, duint size) override
    {
        return false;
    }

    bool getRange(duint addr, duint & base, duint & size) override
    {
        return false;
    }

    bool isCodePtr(duint addr) override
    {
        return false;
    }

    bool isValidPtr(duint addr) override
    {
        return false;
    }
} gInvalidMemoryProvider;

static std::atomic<MemoryProvider*> gMemory{&gInvalidMemoryProvider};

void DbgSetMemoryProvider(MemoryProvider* provider)
{
    gMemory.store(provider ? provider : &gInvalidMemoryProvider);
}

// BRIDGE

static std::atomic<SettingsProvider*> gSettings{nullptr};
static std::atomic<bool> gOnlyCipAutoComments{false};

void BridgeSetSettingsProvider(SettingsProvider* provider)
{
    gSettings.store(provider, std::memory_order_release);
}

void BridgeSetOnlyCipAutoComments(const bool enabled)
{
    gOnlyCipAutoComments.store(enabled, std::memory_order_relaxed);
}

bool BridgeSettingGet(const char* section, const char* key, char* value)
{
    if(!section || section[0] == '\0' || !key || key[0] == '\0' || !value)
        return false;
    auto* provider = gSettings.load(std::memory_order_acquire);
    if(!provider)
        return false;
    return provider->get(section, key, value, MAX_SETTING_SIZE);
}

bool BridgeSettingSet(const char* section, const char* key, const char* value)
{
    if(!section || section[0] == '\0')
        return false;
    if(key && key[0] == '\0')
        return false;
    auto* provider = gSettings.load(std::memory_order_acquire);
    if(!provider)
        return false;
    return provider->set(section, key, value);
}

bool BridgeSettingGetUint(const char* section, const char* key, duint* value)
{
    if(!section || section[0] == '\0' || !key || key[0] == '\0' || !value)
        return false;
    char setting[MAX_SETTING_SIZE] = "";
    if(!BridgeSettingGet(section, key, setting))
        return false;
    const char* begin = setting;
    const char* end = setting + std::strlen(setting);
    while(begin < end && (*begin == ' ' || *begin == '\t'))
        ++begin;
    while(end > begin && (end[-1] == ' ' || end[-1] == '\t'))
        --end;
    if(end - begin >= 2 && begin[0] == '0' && (begin[1] == 'x' || begin[1] == 'X'))
        begin += 2;
    if(begin == end)
        return false;
    duint parsed = 0;
    const auto [ptr, ec] = std::from_chars(begin, end, parsed, 16);
    if(ec != std::errc{} || ptr != end)
        return false;
    *value = parsed;
    return true;
}

bool BridgeSettingSetUint(const char* section, const char* key, duint value)
{
    if(!section || section[0] == '\0' || !key || key[0] == '\0')
        return false;
    if(std::strcmp(section, "Disassembler") == 0 && std::strcmp(key, "OnlyCipAutoComments") == 0)
        gOnlyCipAutoComments.store(value != 0, std::memory_order_relaxed);
    char setting[32] = "";
    std::snprintf(setting, sizeof(setting), "%llX", static_cast<unsigned long long>(value));
    return BridgeSettingSet(section, key, setting);
}

bool BridgeSettingFlush()
{
    auto* provider = gSettings.load(std::memory_order_acquire);
    if(!provider)
        return false;
    return provider->flush();
}

const wchar_t* BridgeUserDirectory()
{
    return L".";
}

void* BridgeAlloc(size_t size)
{
    return malloc(size);
}

void BridgeFree(void* ptr)
{
    free(ptr);
}

// DBG

bool DbgIsDebugging()
{
    return gMemory.load() != &gInvalidMemoryProvider;
}

DBGFUNCTIONS* DbgFunctions()
{
    static DBGFUNCTIONS f = []
    {
        DBGFUNCTIONS funcs{};
        funcs.GetTraceRecordHitCount = [](duint addr) -> duint
        {
            return 0;
        };
        funcs.GetTraceRecordByteType = [](duint addr)
        {
            return TRACERECORDBYTETYPE::TraceRecordByteTypeUnknown;
        };
        funcs.ModBaseFromAddr = [](duint addr) -> duint
        {
            duint base = 0;
            if(!gMemory.load()->modBaseFromAddr(addr, base))
                return 0;
            return base;
        };
        funcs.ModNameFromAddr = [](duint addr, char* name, bool extension)
        {
            return gMemory.load()->modNameFromAddr(addr, name, MAX_MODULE_SIZE, extension);
        };
        funcs.StringFormatInline = [](const char* format, size_t size, char* dest)
        {
            return false;
        };
        funcs.MemIsCodePage = [](duint addr, bool refresh)
        {
            return gMemory.load()->isCodePtr(addr);
        };
        funcs.GetMnemonicBrief = [](const char* mnem, size_t resultSize, char* result)
        {
            *result = '\0';
        };
        funcs.ModRelocationAtAddr = [](duint addr, DBGRELOCATIONINFO * relocation)
        {
            return false;
        };
        funcs.PatchGetEx = [](duint addr, DBGPATCHINFO * info)
        {
            return false;
        };
        funcs.ValFromString = [](const char* expr, duint * value)
        {
            if(!value)
                return false;
            bool success = false;
            *value = DbgEval(expr, &success);
            return success;
        };
        funcs.ModGetParty = [](duint addr)
        {
            return gMemory.load()->modPartyFromAddr(addr);
        };
        funcs.PatchInRange = [](duint start, duint end)
        {
            return false;
        };
        funcs.MemPatch = [](duint start, const unsigned char* data, duint size)
        {
            return gMemory.load()->write(start, data, size);
        };
        return funcs;
    }();
    return &f;
}

bool DbgGetLabelAt(duint addr, SEGTYPE /*seg*/, char* label)
{
    if(!addr || !label)
        return false;
    return gMemory.load()->labelFromAddr(addr, label, MAX_LABEL_SIZE);
}

bool DbgGetSymbolAt(duint addr, DbgSymbolInfo & out)
{
    if(!addr)
        return false;
    return gMemory.load()->symbolFromAddr(addr, out);
}

bool DbgGetModuleAt(duint addr, char* module)
{
    if(!addr || !module)
        return false;
    return gMemory.load()->modNameFromAddr(addr, module, MAX_MODULE_SIZE, false);
}

static size_t readAvailableMemory(MemoryProvider* mem, duint addr, uint8_t* out, size_t maxBytes)
{
    if(!mem || !addr || !out || maxBytes == 0)
        return 0;

    size_t total = 0;
    for(int chunk = 0; chunk < 2 && total < maxBytes; ++chunk)
    {
        const duint cur = addr + total;
        if(cur < addr || !mem->isValidPtr(cur))
            break;

        size_t want = maxBytes - total;
        duint base = 0;
        duint rangeSize = 0;
        if(mem->getRange(cur, base, rangeSize) && cur >= base && rangeSize > (cur - base))
        {
            const duint avail = rangeSize - (cur - base);
            if(avail < want)
                want = static_cast<size_t>(avail);
        }
        if(want == 0 || !mem->read(cur, out + total, want))
            break;
        total += want;
    }
    return total;
}

enum class BridgeUtf8Status
{
    Ok,
    Truncated,
    Invalid,
};

enum class BridgeStringKind
{
    None,
    Utf8,
    Utf16Le,
};

static BridgeUtf8Status decodeUtf8CodePoint(const uint8_t* data, size_t len, size_t & pos, uint32_t & cp)
{
    const uint8_t b0 = data[pos];
    if(b0 < 0x80)
    {
        cp = b0;
        pos += 1;
        return BridgeUtf8Status::Ok;
    }
    if(b0 >= 0xC2 && b0 <= 0xDF)
    {
        if(pos + 2 > len)
            return BridgeUtf8Status::Truncated;
        const uint8_t b1 = data[pos + 1];
        if((b1 & 0xC0) != 0x80)
            return BridgeUtf8Status::Invalid;
        cp = (static_cast<uint32_t>(b0 & 0x1F) << 6) | static_cast<uint32_t>(b1 & 0x3F);
        pos += 2;
        return BridgeUtf8Status::Ok;
    }
    if(b0 >= 0xE0 && b0 <= 0xEF)
    {
        if(pos + 2 <= len)
        {
            const uint8_t b1 = data[pos + 1];
            if((b1 & 0xC0) != 0x80)
                return BridgeUtf8Status::Invalid;
            if((b0 == 0xE0 && b1 < 0xA0) || (b0 == 0xED && b1 >= 0xA0))
                return BridgeUtf8Status::Invalid;
        }
        if(pos + 3 > len)
            return BridgeUtf8Status::Truncated;
        const uint8_t b1 = data[pos + 1];
        const uint8_t b2 = data[pos + 2];
        if((b2 & 0xC0) != 0x80)
            return BridgeUtf8Status::Invalid;
        cp = (static_cast<uint32_t>(b0 & 0x0F) << 12)
             | (static_cast<uint32_t>(b1 & 0x3F) << 6)
             | static_cast<uint32_t>(b2 & 0x3F);
        pos += 3;
        return BridgeUtf8Status::Ok;
    }
    if(b0 >= 0xF0 && b0 <= 0xF4)
    {
        if(pos + 2 <= len)
        {
            const uint8_t b1 = data[pos + 1];
            if((b1 & 0xC0) != 0x80)
                return BridgeUtf8Status::Invalid;
            if((b0 == 0xF0 && b1 < 0x90) || (b0 == 0xF4 && b1 > 0x8F))
                return BridgeUtf8Status::Invalid;
        }
        if(pos + 3 <= len && (data[pos + 2] & 0xC0) != 0x80)
            return BridgeUtf8Status::Invalid;
        if(pos + 4 > len)
            return BridgeUtf8Status::Truncated;
        const uint8_t b1 = data[pos + 1];
        const uint8_t b2 = data[pos + 2];
        const uint8_t b3 = data[pos + 3];
        if((b3 & 0xC0) != 0x80)
            return BridgeUtf8Status::Invalid;
        cp = (static_cast<uint32_t>(b0 & 0x07) << 18)
             | (static_cast<uint32_t>(b1 & 0x3F) << 12)
             | (static_cast<uint32_t>(b2 & 0x3F) << 6)
             | static_cast<uint32_t>(b3 & 0x3F);
        pos += 4;
        return BridgeUtf8Status::Ok;
    }
    return BridgeUtf8Status::Invalid;
}

static bool isPrintableOrSpaceAscii(uint32_t cp)
{
    return (cp >= 0x20 && cp <= 0x7E)
           || cp == '\t' || cp == '\n' || cp == '\r' || cp == '\v' || cp == '\f';
}

static bool isAllowedStringCodePoint(uint32_t cp, bool isUtf16)
{
    if(cp < 0x80)
        return isPrintableOrSpaceAscii(cp);
    if(cp < 0xA0)
        return false;
    if(isUtf16 && cp == 0xFF)
        return false;
    if(cp >= 0xD800 && cp <= 0xF8FF)
        return false;
    if((cp >= 0xFDD0 && cp <= 0xFDEF) || (cp & 0xFFFE) == 0xFFFE)
        return false;
    if(cp >= 0xFFF0 && cp <= 0xFFFF)
        return false;
    return cp <= 0x10FFFF;
}

static bool appendEscapedCodePoint(std::string & out, size_t maxOut, uint32_t cp)
{
    char buf[4];
    size_t len = 0;
    switch(cp)
    {
    case '\t':
        buf[0] = '\\';
        buf[1] = 't';
        len = 2;
        break;
    case '\f':
        buf[0] = '\\';
        buf[1] = 'f';
        len = 2;
        break;
    case '\v':
        buf[0] = '\\';
        buf[1] = 'v';
        len = 2;
        break;
    case '\n':
        buf[0] = '\\';
        buf[1] = 'n';
        len = 2;
        break;
    case '\r':
        buf[0] = '\\';
        buf[1] = 'r';
        len = 2;
        break;
    case '\\':
        buf[0] = '\\';
        buf[1] = '\\';
        len = 2;
        break;
    case '\"':
        buf[0] = '\\';
        buf[1] = '\"';
        len = 2;
        break;
    default:
        if(cp < 0x80)
        {
            buf[0] = static_cast<char>(cp);
            len = 1;
        }
        else if(cp < 0x800)
        {
            buf[0] = static_cast<char>(0xC0 | (cp >> 6));
            buf[1] = static_cast<char>(0x80 | (cp & 0x3F));
            len = 2;
        }
        else if(cp < 0x10000)
        {
            buf[0] = static_cast<char>(0xE0 | (cp >> 12));
            buf[1] = static_cast<char>(0x80 | ((cp >> 6) & 0x3F));
            buf[2] = static_cast<char>(0x80 | (cp & 0x3F));
            len = 3;
        }
        else
        {
            buf[0] = static_cast<char>(0xF0 | (cp >> 18));
            buf[1] = static_cast<char>(0x80 | ((cp >> 12) & 0x3F));
            buf[2] = static_cast<char>(0x80 | ((cp >> 6) & 0x3F));
            buf[3] = static_cast<char>(0x80 | (cp & 0x3F));
            len = 4;
        }
        break;
    }

    if(out.size() + len > maxOut)
        return false;
    out.append(buf, len);
    return true;
}

static bool parseUtf8String(const uint8_t* data, size_t len, bool mayHaveMore,
                            bool & hitNul, std::string & out, size_t maxOut)
{
    out.clear();
    hitNul = false;
    size_t count = 0;
    size_t pos = 0;
    bool outputFull = false;

    while(pos < len)
    {
        if(data[pos] == 0)
        {
            hitNul = true;
            break;
        }
        uint32_t cp = 0;
        const BridgeUtf8Status status = decodeUtf8CodePoint(data, len, pos, cp);
        if(status == BridgeUtf8Status::Invalid)
            return false;
        if(status == BridgeUtf8Status::Truncated)
        {
            if(!mayHaveMore)
                return false;
            break;
        }
        if(!isAllowedStringCodePoint(cp, false))
            return false;
        ++count;
        if(!outputFull && !appendEscapedCodePoint(out, maxOut, cp))
            outputFull = true;
    }
    return count >= 2;
}

static bool parseUtf16LeString(const uint8_t* data, size_t len, bool mayHaveMore,
                               bool & hitNul, std::string & out, size_t maxOut)
{
    out.clear();
    hitNul = false;
    size_t count = 0;
    size_t latin1Count = 0;
    size_t pos = 0;
    bool outputFull = false;

    while(pos + 2 <= len)
    {
        const auto u0 = static_cast<uint16_t>(data[pos] | (static_cast<uint16_t>(data[pos + 1]) << 8));
        if(u0 == 0)
        {
            hitNul = true;
            break;
        }
        pos += 2;
        uint32_t cp = u0;
        if(u0 >= 0xD800 && u0 <= 0xDBFF)
        {
            if(pos + 2 > len)
            {
                if(!mayHaveMore)
                    return false;
                break;
            }
            const auto u1 = static_cast<uint16_t>(data[pos] | (static_cast<uint16_t>(data[pos + 1]) << 8));
            if(u1 < 0xDC00 || u1 > 0xDFFF)
                return false;
            pos += 2;
            cp = 0x10000u + ((static_cast<uint32_t>(u0 - 0xD800u) << 10) | static_cast<uint32_t>(u1 - 0xDC00u));
        }
        else if(u0 >= 0xDC00 && u0 <= 0xDFFF)
        {
            return false;
        }
        if(!isAllowedStringCodePoint(cp, true))
            return false;
        ++count;
        if(cp < 0x100)
            ++latin1Count;
        if(!outputFull && !appendEscapedCodePoint(out, maxOut, cp))
            outputFull = true;
    }
    if(!hitNul && !mayHaveMore && pos < len)
        return false;
    // Arbitrary byte pairs frequently map into CJK/Hangul BMP blocks; require a majority
    // of zero-high-byte (Latin-1) UTF-16LE code units so binary data isn't misread as wide text.
    return count >= 2 && latin1Count * 2 > count;
}

static BridgeStringKind detectDirectStringFromProbe(MemoryProvider* mem, duint addr,
        const uint8_t* probe, size_t probeLen, size_t probeCap,
        std::string & body, size_t maxBody)
{
    constexpr size_t kFullUtf8ReadBytes = MAX_STRING_SIZE;
    constexpr size_t kFullUtf16ReadBytes = MAX_STRING_SIZE * 2;
    bool hitNul = false;

    if(parseUtf8String(probe, probeLen, probeLen == probeCap, hitNul, body, maxBody))
    {
        if(hitNul || probeLen < probeCap)
            return BridgeStringKind::Utf8;
        uint8_t full[kFullUtf8ReadBytes];
        const size_t fullLen = readAvailableMemory(mem, addr, full, sizeof(full));
        if(fullLen >= 2 && parseUtf8String(full, fullLen, fullLen == sizeof(full), hitNul, body, maxBody))
            return BridgeStringKind::Utf8;
    }

    if(parseUtf16LeString(probe, probeLen, probeLen == probeCap, hitNul, body, maxBody))
    {
        if(hitNul || probeLen < probeCap)
            return BridgeStringKind::Utf16Le;
        uint8_t full[kFullUtf16ReadBytes];
        const size_t fullLen = readAvailableMemory(mem, addr, full, sizeof(full));
        if(fullLen >= 4 && parseUtf16LeString(full, fullLen, fullLen == sizeof(full), hitNul, body, maxBody))
            return BridgeStringKind::Utf16Le;
    }

    return BridgeStringKind::None;
}

static bool formatDetectedString(char* dest, size_t destSize, bool indirect,
                                 BridgeStringKind kind, const std::string & body)
{
    if(!dest || destSize < 4 || kind == BridgeStringKind::None)
        return false;

    const char* prefix = "";
    if(indirect)
        prefix = (kind == BridgeStringKind::Utf16Le) ? "&L\"" : "&\"";
    else
        prefix = (kind == BridgeStringKind::Utf16Le) ? "L\"" : "\"";

    const size_t prefixLen = std::strlen(prefix);
    if(prefixLen + 2 > destSize)
        return false;

    const size_t maxBody = destSize - prefixLen - 2; // closing '"' + '\0'
    const size_t copyLen = std::min(body.size(), maxBody);
    std::memcpy(dest, prefix, prefixLen);
    if(copyLen > 0)
        std::memcpy(dest + prefixLen, body.data(), copyLen);
    dest[prefixLen + copyLen] = '\"';
    dest[prefixLen + copyLen + 1] = '\0';
    return true;
}

static bool isStackPointerReg(ZydisRegister reg)
{
    switch(reg)
    {
    case ZYDIS_REGISTER_RSP:
    case ZYDIS_REGISTER_ESP:
    case ZYDIS_REGISTER_SP:
    case ZYDIS_REGISTER_SPL:
    case ZYDIS_REGISTER_RBP:
    case ZYDIS_REGISTER_EBP:
    case ZYDIS_REGISTER_BP:
    case ZYDIS_REGISTER_BPL:
        return true;
    default:
        return false;
    }
}

static std::string formatAutoCommentOperandText(const Zydis & zydis, uint8_t opIndex)
{
    std::string text = zydis.OperandText(opIndex);
    for(size_t pos = text.find("0x"); pos != std::string::npos; pos = text.find("0x", pos))
        text.erase(pos, 2);
    return text;
}

bool DbgGetCommentAt(duint addr, char* comment)
{
    if(!addr || !comment)
        return false;
    *comment = '\0';

    MemoryProvider* mem = gMemory.load();
    uint8_t code[MAX_DISASM_BUFFER] = {};
    const size_t codeLen = readAvailableMemory(mem, addr, code, sizeof(code));
    if(codeLen == 0)
        return false;

    const bool is64 = mem->is64Bit();
    thread_local bool zydisIs64 = true;
    thread_local Zydis zydis(true);
    if(zydisIs64 != is64)
    {
        zydis.Reset(is64);
        zydisIs64 = is64;
    }
    if(!zydis.Disassemble(addr, code, codeLen) || zydis.IsNop())
        return false;

    constexpr duint kMinProbeAddress = 0x1000;
    bool getregs = mem->isPaused();
    if(getregs && gOnlyCipAutoComments.load(std::memory_order_relaxed))
    {
        duint cip = 0;
        getregs = mem->readRegister("cip", cip) && cip == addr;
    }

    const bool isBranch = zydis.IsBranchType(Zydis::BTJmp | Zydis::BTLoop | Zydis::BTRet | Zydis::BTCall);
    const ZydisMnemonic mnemonic = zydis.GetId();
    const uint8_t opCount = std::min<uint8_t>(zydis.OpCount(), 3);

    std::string result;
    std::vector<std::string> seenEntries;
    seenEntries.reserve(opCount);
    char stringText[MAX_STRING_SIZE];
    char labelText[MAX_LABEL_SIZE];

    auto appendEntry = [&result, &seenEntries](const std::string & entry)
    {
        if(entry.empty() || std::find(seenEntries.begin(), seenEntries.end(), entry) != seenEntries.end())
            return;
        seenEntries.push_back(entry);
        if(!result.empty())
            result.append(", ");
        result.append(entry);
    };

    for(uint8_t i = 0; i < opCount; ++i)
    {
        const auto & op = zydis[i];
        std::string entry;

        if(op.type == ZYDIS_OPERAND_TYPE_IMMEDIATE)
        {
            const duint constant = static_cast<duint>(zydis.ResolveOpValue(i, [](ZydisRegister) -> uint64_t { return 0; }));
            if(isBranch)
            {
                if(constant == addr + zydis.Size() && zydis.IsCall())
                    entry = "call $0";
            }
            else
            {
                const std::string opText = formatAutoCommentOperandText(zydis, i);
                if(opText.empty())
                    continue;
                if(constant < 256 && isPrintableOrSpaceAscii(static_cast<uint32_t>(constant))
                        && (mnemonic == ZYDIS_MNEMONIC_CMP || mnemonic == ZYDIS_MNEMONIC_MOV))
                {
                    std::string escaped;
                    appendEscapedCodePoint(escaped, 8, static_cast<uint32_t>(constant));
                    entry = opText;
                    entry.append(":'");
                    entry.append(escaped);
                    entry.push_back('\'');
                }
                else if(constant >= kMinProbeAddress && DbgGetStringAt(mem, constant, stringText))
                {
                    entry = opText + ":" + stringText;
                }
            }
        }
        else if(op.type == ZYDIS_OPERAND_TYPE_MEMORY)
        {
            const auto & memOp = op.mem;
            const bool needsSegBase = (memOp.segment == ZYDIS_REGISTER_FS || memOp.segment == ZYDIS_REGISTER_GS);
            const bool isStaticMem = !needsSegBase && memOp.index == ZYDIS_REGISTER_NONE
                                     && (memOp.base == ZYDIS_REGISTER_RIP || memOp.base == ZYDIS_REGISTER_EIP || memOp.base == ZYDIS_REGISTER_NONE);

            if(isStaticMem)
            {
                if(isBranch)
                    continue;
                duint targetAddr = 0;
                if(memOp.base == ZYDIS_REGISTER_RIP)
                    targetAddr = addr + zydis.Size() + static_cast<duint>(memOp.disp.value);
                else if(memOp.base == ZYDIS_REGISTER_EIP)
                    targetAddr = (addr + zydis.Size() + static_cast<duint>(memOp.disp.value)) & 0xFFFFFFFFu;
                else
                    targetAddr = is64 ? static_cast<duint>(memOp.disp.value)
                                 : (static_cast<duint>(memOp.disp.value) & 0xFFFFFFFFu);
                if(targetAddr >= kMinProbeAddress && DbgGetStringAt(mem, targetAddr, stringText))
                {
                    const std::string opText = formatAutoCommentOperandText(zydis, i);
                    if(!opText.empty())
                        entry = opText + ":" + stringText;
                }
            }
            else if(getregs)
            {
                bool regFailed = false;
                duint segBase = 0;
                if(needsSegBase)
                {
                    const char* segName = (memOp.segment == ZYDIS_REGISTER_FS) ? "fs_base" : "gs_base";
                    if(!mem->readRegister(segName, segBase))
                        regFailed = true;
                }
                const duint ea = segBase + static_cast<duint>(zydis.ResolveOpValue(i, [&](ZydisRegister reg) -> uint64_t
                {
                    if(reg == ZYDIS_REGISTER_NONE)
                        return 0;
                    const char* regName = zydis.RegName(reg);
                    duint val = 0;
                    if(!regName || !mem->readRegister(regName, val))
                    {
                        regFailed = true;
                        return 0;
                    }
                    return val;
                }));
                if(regFailed || ea < kMinProbeAddress)
                    continue;

                const std::string opText = formatAutoCommentOperandText(zydis, i);
                if(opText.empty())
                    continue;

                if(memOp.type != ZYDIS_MEMOP_TYPE_AGEN && op.size >= 32 && op.size <= 64 && (op.size % 8) == 0)
                {
                    const size_t readBytes = std::min<size_t>(op.size / 8, sizeof(duint));
                    duint memValue = 0;
                    if(mem->isValidPtr(ea) && mem->read(ea, &memValue, readBytes) && memValue >= kMinProbeAddress)
                    {
                        if(!isBranch && DbgGetStringAt(mem, memValue, stringText))
                            entry = "[" + opText + "]:" + stringText;
                        else if(mem->labelFromAddr(memValue, labelText, sizeof(labelText)) && labelText[0] != '\0')
                            entry = "[" + opText + "]:" + labelText;
                    }
                }
                if(entry.empty())
                {
                    if(!isBranch && DbgGetStringAt(mem, ea, stringText))
                        entry = opText + ":" + stringText;
                    else if(mem->labelFromAddr(ea, labelText, sizeof(labelText)) && labelText[0] != '\0')
                        entry = opText + ":" + labelText;
                }
            }
        }
        else if(op.type == ZYDIS_OPERAND_TYPE_REGISTER)
        {
            if(!getregs || isStackPointerReg(op.reg.value))
                continue;
            const char* regName = zydis.RegName(op.reg.value);
            duint val = 0;
            if(!regName || !mem->readRegister(regName, val) || val < kMinProbeAddress)
                continue;

            const std::string opText = formatAutoCommentOperandText(zydis, i);
            if(opText.empty())
                continue;
            if(!isBranch && DbgGetStringAt(mem, val, stringText))
                entry = opText + ":" + stringText;
            else if(mem->labelFromAddr(val, labelText, sizeof(labelText)) && labelText[0] != '\0')
                entry = opText + ":" + labelText;
        }

        appendEntry(entry);
    }

    if(result.empty())
        return false;

    comment[0] = '\1';
    const size_t maxPayload = MAX_COMMENT_SIZE - 2;
    size_t copyLen = std::min(result.size(), maxPayload);
    while(copyLen > 0 && copyLen < result.size() && (static_cast<unsigned char>(result[copyLen]) & 0xC0) == 0x80)
        --copyLen;
    if(copyLen < result.size())
    {
        size_t backslashes = 0;
        for(size_t k = copyLen; k > 0 && result[k - 1] == '\\'; --k)
            ++backslashes;
        if((backslashes & 1u) != 0 && copyLen > 0)
            --copyLen;
    }
    std::memcpy(comment + 1, result.data(), copyLen);
    comment[1 + copyLen] = '\0';
    return true;
}

// TODO: persist address colors in the cross debugger database.
bool DbgGetAddressColorAt(duint addr, unsigned int* color)
{
    return false;
}

bool DbgSetAddressColorRange(duint start, duint end, unsigned int color)
{
    return false;
}

void DbgDelAddressColorRange(duint start, duint end)
{
}

bool DbgGetBookmarkAt(duint addr)
{
    return false;
}

static std::atomic<BreakpointQueryFunc> gBreakpointQuery{nullptr};

void DbgSetBreakpointQuery(BreakpointQueryFunc func)
{
    gBreakpointQuery.store(func);
}

BPXTYPE DbgGetBpxTypeAt(duint addr)
{
    auto query = gBreakpointQuery.load();
    if(query)
        return query(addr);
    return bp_none;
}

bool DbgMemIsValidReadPtr(duint addr)
{
    return gMemory.load()->isValidPtr(addr);
}

bool DbgGetStringAt(MemoryProvider* mem, duint addr, char* str)
{
    if(!mem || addr < 0x1000 || !str)
        return false;
    *str = '\0';

    constexpr size_t kProbeBytes = 64;
    uint8_t probe[kProbeBytes];
    const size_t probeLen = readAvailableMemory(mem, addr, probe, sizeof(probe));
    if(probeLen < 2)
        return false;

    const size_t ptrSize = mem->is64Bit() ? sizeof(uint64_t) : sizeof(uint32_t);
    if(probeLen >= ptrSize)
    {
        duint target = 0;
        std::memcpy(&target, probe, ptrSize);
        if(target >= 0x1000 && mem->isValidPtr(target))
        {
            // Short UTF-16LE strings (e.g. u"A@" = 0x00400041) can alias a valid 32-bit or
            // non-PIE 64-bit mapped address, whereas 64-bit PIE pointers (0x000055555555xxxx)
            // fail parseUtf16LeString's Latin-1 majority rule.
            std::string body;
            bool hitNul = false;
            const bool directUtf16 = parseUtf16LeString(probe, probeLen, probeLen == sizeof(probe), hitNul, body, MAX_STRING_SIZE - 5);
            if(!directUtf16)
            {
                uint8_t targetProbe[kProbeBytes];
                const size_t targetProbeLen = readAvailableMemory(mem, target, targetProbe, sizeof(targetProbe));
                if(targetProbeLen < 2)
                    return false;
                if(targetProbeLen >= ptrSize)
                {
                    duint target2 = 0;
                    std::memcpy(&target2, targetProbe, ptrSize);
                    if(target2 >= 0x1000 && mem->isValidPtr(target2))
                    {
                        bool targetHitNul = false;
                        if(!parseUtf16LeString(targetProbe, targetProbeLen, targetProbeLen == sizeof(targetProbe), targetHitNul, body, MAX_STRING_SIZE - 6))
                            return false;
                    }
                }
                const BridgeStringKind kind = detectDirectStringFromProbe(
                                                  mem, target, targetProbe, targetProbeLen, sizeof(targetProbe),
                                                  body, MAX_STRING_SIZE - 6);
                if(kind == BridgeStringKind::None)
                    return false;
                return formatDetectedString(str, MAX_STRING_SIZE, true, kind, body);
            }
        }
    }

    std::string body;
    const BridgeStringKind kind = detectDirectStringFromProbe(
                                      mem, addr, probe, probeLen, sizeof(probe),
                                      body, MAX_STRING_SIZE - 5);
    if(kind == BridgeStringKind::None)
        return false;
    return formatDetectedString(str, MAX_STRING_SIZE, false, kind, body);
}

bool DbgGetStringAt(duint addr, char* str)
{
    return DbgGetStringAt(gMemory.load(), addr, str);
}

static void trimRange(const char* & begin, const char* & end)
{
    while(begin < end && std::isspace(static_cast<unsigned char>(*begin)))
        ++begin;
    while(end > begin && std::isspace(static_cast<unsigned char>(end[-1])))
        --end;
}

static bool evalNumericOrReg(const char* begin, const char* end, duint & value)
{
    trimRange(begin, end);
    if(begin == end)
        return false;

    const auto len = static_cast<size_t>(end - begin);

    // 1. Explicit 0x / 0X prefix is always hexadecimal.
    if(len >= 2 && begin[0] == '0' && (begin[1] == 'x' || begin[1] == 'X'))
    {
        if(len == 2)
            return false;
        duint parsed = 0;
        const auto [ptr, ec] = std::from_chars(begin + 2, end, parsed, 16);
        if(ec != std::errc{} || ptr != end)
            return false;
        value = parsed;
        return true;
    }

    // 2. Register names.
    if(std::isalpha(static_cast<unsigned char>(begin[0])) && len <= 15)
    {
        char regName[16];
        bool validIdent = true;
        for(size_t i = 0; i < len; ++i)
        {
            const auto ch = static_cast<unsigned char>(begin[i]);
            if(!std::isalnum(ch) && ch != '_')
            {
                validIdent = false;
                break;
            }
            regName[i] = static_cast<char>(std::tolower(ch));
        }
        if(validIdent)
        {
            regName[len] = '\0';
            if(gMemory.load()->readRegister(regName, value))
                return true;
        }
    }

    // 3. Bare hexadecimal (matches Windows x64dbg so "rsp+c", "main+f" parse as hex offsets).
    duint parsed = 0;
    const auto [ptr, ec] = std::from_chars(begin, end, parsed, 16);
    if(ec == std::errc{} && ptr == end)
    {
        value = parsed;
        return true;
    }
    return false;
}

static bool evalAtom(const char* begin, const char* end, duint & value, bool allowSymbol, bool allowModule)
{
    trimRange(begin, end);
    if(begin == end)
        return false;
    if(evalNumericOrReg(begin, end, value))
        return true;

    const auto len = static_cast<size_t>(end - begin);
    if((allowSymbol || allowModule) && len <= MAX_STRING_SIZE)
    {
        const std::string term(begin, len);
        auto* mem = gMemory.load();
        if(allowSymbol && mem->symbolFromName(term.c_str(), value))
            return true;
        if(allowModule && mem->modBaseFromName(term.c_str(), value))
            return true;
    }
    return false;
}

static bool evalSignedAtom(const char* begin, const char* end, duint & value, bool allowSymbol, bool allowModule)
{
    trimRange(begin, end);
    if(begin == end)
        return false;
    if(evalAtom(begin, end, value, allowSymbol, allowModule))
        return true;
    if(*begin == '+' || *begin == '-')
    {
        duint rhs = 0;
        if(evalAtom(begin + 1, end, rhs, allowSymbol, allowModule))
        {
            value = (*begin == '-') ? (static_cast<duint>(0) - rhs) : rhs;
            return true;
        }
    }
    return false;
}

static bool evalExpr(const char* begin, const char* end, duint & value)
{
    trimRange(begin, end);
    if(begin == end)
        return false;

    // Peel trailing "+/- <hex|register>" terms from the right so hyphenated modules and
    // C++ names ("ld-linux-x86-64:malloc+10", "Foo::operator<<(int)+8") stay intact.
    duint rhsAcc = 0;
    while(true)
    {
        trimRange(begin, end);
        if(begin == end)
            return false;

        duint whole = 0;
        if(evalSignedAtom(begin, end, whole, false, false))
        {
            value = whole + rhsAcc;
            return true;
        }

        const char* split = nullptr;
        duint rhs = 0;
        for(const char* p = end - 1; p > begin; --p)
        {
            if(*p != '+' && *p != '-')
                continue;

            // Keep the second sign in "rsp + -8" attached to RHS unless LHS is itself a
            // complete atom such as "libstdc++" or "Foo::operator++".
            const char* prev = p;
            while(prev > begin && std::isspace(static_cast<unsigned char>(prev[-1])))
                --prev;
            if(prev > begin && (prev[-1] == '+' || prev[-1] == '-'))
            {
                duint lhsProbe = 0;
                if(!evalSignedAtom(begin, p, lhsProbe, false, true) &&
                        !evalSignedAtom(begin, p, lhsProbe, true, false))
                    continue;
            }

            if(evalSignedAtom(p + 1, end, rhs, false, false))
            {
                split = p;
                break;
            }
        }
        if(split)
        {
            // Keep hyphenated module names like "ld-linux-x86-64" intact before peeling "-64".
            if(evalSignedAtom(begin, end, whole, false, true))
            {
                value = whole + rhsAcc;
                return true;
            }
            rhsAcc = (*split == '-') ? (rhsAcc - rhs) : (rhsAcc + rhs);
            end = split;
            continue;
        }

        if(evalSignedAtom(begin, end, whole, true, true))
        {
            value = whole + rhsAcc;
            return true;
        }
        return false;
    }
}

duint DbgEval(const char* expr, bool* success)
{
    if(success)
        *success = false;
    if(!expr)
        return 0;

    duint total = 0;
    if(!evalExpr(expr, expr + std::strlen(expr), total))
        return 0;

    if(success)
        *success = true;
    return total;
}

duint DbgValFromString(const char* expr)
{
    return DbgEval(expr, nullptr);
}

bool DbgCmdExec(const char* cmd)
{
    printf("DbgCmdExec(\"%s\")\n", cmd);
    return false;
}

bool DbgCmdExecDirect(const char* cmd)
{
    printf("DbgCmdExecDirect(\"%s\")\n", cmd);
    return false;
}

bool DbgCmdExec(const QString & cmd)
{
    return DbgCmdExec(cmd.toUtf8().constData());
}

bool DbgCmdExecDirect(const QString & cmd)
{
    return DbgCmdExecDirect(cmd.toUtf8().constData());
}

duint DbgMemFindBaseAddr(duint addr, duint* size)
{
    duint rangeBase = 0;
    duint rangeSize = 0;
    if(!gMemory.load()->getRange(addr, rangeBase, rangeSize))
        return 0;

    if(size != nullptr)
        *size = rangeSize;

    return rangeBase;
}

bool DbgMemRead(duint addr, void* dest, size_t size)
{
    return gMemory.load()->read(addr, dest, size);
}

FUNCTYPE DbgGetFunctionTypeAt(duint addr)
{
    return FUNC_NONE;
}

XREFTYPE DbgGetXrefTypeAt(duint addr)
{
    return XREF_NONE;
}

ARGTYPE DbgGetArgTypeAt(duint addr)
{
    return ARG_NONE;
}

LOOPTYPE DbgGetLoopTypeAt(duint addr, int depth)
{
    return LOOP_NONE;
}

duint DbgGetBranchDestination(duint addr)
{
    MemoryProvider* mem = gMemory.load();
    uint8_t data[MAX_DISASM_BUFFER] = {};
    const size_t len = readAvailableMemory(mem, addr, data, sizeof(data));
    if(len == 0)
        return 0;

    const bool is64 = mem->is64Bit();
    thread_local bool zydisIs64 = true;
    thread_local Zydis zydis(true);
    if(zydisIs64 != is64)
    {
        zydis.Reset(is64);
        zydisIs64 = is64;
    }
    if(!zydis.Disassemble(addr, data, len))
        return 0;
    if(const duint direct = zydis.BranchDestination(); direct != 0)
        return direct;

    // Resolve static indirect call/jmp targets such as -fno-plt `call qword ptr [rip + got]`.
    if((zydis.IsCall() || zydis.IsJump()) && zydis.OpCount() >= 1)
    {
        const auto & op = zydis[0];
        if(op.type == ZYDIS_OPERAND_TYPE_MEMORY &&
                op.mem.segment != ZYDIS_REGISTER_FS && op.mem.segment != ZYDIS_REGISTER_GS &&
                op.mem.index == ZYDIS_REGISTER_NONE)
        {
            duint ea = 0;
            bool hasEa = false;
            if(op.mem.base == ZYDIS_REGISTER_RIP)
            {
                ea = addr + zydis.Size() + static_cast<duint>(op.mem.disp.value);
                hasEa = true;
            }
            else if(op.mem.base == ZYDIS_REGISTER_EIP)
            {
                ea = (addr + zydis.Size() + static_cast<duint>(op.mem.disp.value)) & 0xFFFFFFFFu;
                hasEa = true;
            }
            else if(op.mem.base == ZYDIS_REGISTER_NONE && op.mem.disp.has_displacement)
            {
                ea = is64 ? static_cast<duint>(op.mem.disp.value)
                     : (static_cast<duint>(op.mem.disp.value) & 0xFFFFFFFFu);
                hasEa = true;
            }
            const size_t ptrSize = is64 ? sizeof(uint64_t) : sizeof(uint32_t);
            if(hasEa && ea >= 0x1000 && mem->isValidPtr(ea))
            {
                duint target = 0;
                if(mem->read(ea, &target, ptrSize))
                    return target;
            }
        }
    }
    return 0;
}

bool DbgIsJumpGoingToExecute(duint addr)
{
    return false; // TODO
}

bool DbgXrefGet(duint addr, XREF_INFO* info)
{
    return false;
}

void DbgReleaseEncodeTypeBuffer(void* buffer)
{
    BridgeFree(buffer);
}

void* DbgGetEncodeTypeBuffer(duint addr, duint* size)
{
    return nullptr;
}

bool DbgSetEncodeType(duint addr, duint size, ENCODETYPE type)
{
    return false;
}

void DbgDelEncodeTypeRange(duint start, duint end)
{
}

void DbgDelEncodeTypeSegment(duint start)
{
}

// GUI

void GuiExecuteOnGuiThreadEx(GuiCallback callback, void* data)
{
    if(QThread::currentThread() == QCoreApplication::instance()->thread())
    {
        callback(data);
        return;
    }
    QMetaObject::invokeMethod(QCoreApplication::instance(), [callback, data]()
    {
        callback(data);
    }, Qt::QueuedConnection);
}

void GuiAddLogMessage(const char* msg)
{
    Bridge::getBridge()->addMsgToLog(msg);
}

void GuiUpdateAllViews()
{
    Bridge::getBridge()->repaintTableView();
    Bridge::getBridge()->updateDisassembly();
    Bridge::getBridge()->updateDump();
}

void GuiUpdatePatches()
{
}

Bridge* Bridge::getBridge()
{
    static Bridge i;
    return &i;
}

void Bridge::CopyToClipboard(const QString & str)
{
    QGuiApplication::clipboard()->setText(str);
}

void Bridge::addMsgToLog(const QByteArray & bytes)
{
    printf("addMsgToLog: %s\n", bytes.data());
}

void Bridge::setDebugState(DBGSTATE state, duint cip)
{
    switch(state)
    {
    case paused:
        mIsRunning = false;
        mLastCip = cip;
        break;
    case running:
        mIsRunning = true;
        break;
    case stopped:
    case initialized:
        mIsRunning = false;
        mLastCip = 0;
        break;
    }
    emit dbgStateChanged(state);
}
