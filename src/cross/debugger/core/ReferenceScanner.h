#pragma once

#include <Bridge.h>
#include <QString>
#include <atomic>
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

struct ReferenceScanRange
{
    duint base = 0;
    duint size = 0;
    duint moduleBase = 0;
    duint moduleEnd = 0;
    QString moduleName;
    bool hasSectionHeaders = false;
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
        duint anchorSize = 0);

using ReferenceBatchCallback = std::function<void(int percent, const QString & taskName,
                               std::vector<ReferenceMatch> && batch)>;

void scanReferences(DbgAdapter* adapter,
                    ReferenceSearchKind kind,
                    const std::vector<ReferenceScanRange> & ranges,
                    const std::atomic<bool> & cancelled,
                    const ReferenceBatchCallback & onBatch);
