#pragma once

#include <Bridge.h>
#include <QString>
#include <atomic>
#include <cstdint>
#include <functional>
#include <utility>
#include <vector>

class DbgAdapter;

enum class ReferenceSearchKind
{
    StringReferences,
    IntermodularCalls,
};

enum class ReferenceSearchScope
{
    CurrentRegion,
    CurrentModule,
    UserModules,
    AllModules,
};

enum class ReferenceScanStatus
{
    Completed,
    Cancelled,
    Aborted,
};

struct ReferenceScanRange
{
    duint base = 0;
    duint size = 0;
    duint moduleBase = 0;
    QString moduleName;
    std::vector<std::pair<duint, duint>> moduleRanges;
    std::vector<std::pair<duint, duint>> pltRanges;
};

struct ReferenceMatch
{
    duint address = 0;
    duint targetAddress = 0;
    QString addressText;
    QString targetAddressText;
    QString disasm;
    QString module;
    QString info;
};

QString referenceSearchTitle(DbgAdapter* adapter, ReferenceSearchKind kind,
                             ReferenceSearchScope scope, duint anchorAddress);

std::vector<ReferenceScanRange> collectReferenceScanRanges(DbgAdapter* adapter,
        ReferenceSearchKind kind,
        ReferenceSearchScope scope,
        duint anchorAddress,
        duint anchorSize,
        const std::atomic<bool> & cancelled,
        uint64_t expectedGeneration);

using ReferenceBatchCallback = std::function<void(int percent, const QString & taskName,
                               std::vector<ReferenceMatch> && batch)>;

ReferenceScanStatus scanReferences(DbgAdapter* adapter,
                                   ReferenceSearchKind kind,
                                   const std::vector<ReferenceScanRange> & ranges,
                                   const std::atomic<bool> & cancelled,
                                   uint64_t expectedGeneration,
                                   const ReferenceBatchCallback & onBatch);
