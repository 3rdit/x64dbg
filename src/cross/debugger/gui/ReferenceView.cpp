#include "gui/ReferenceView.h"

#include <Configuration.h>
#include <Gui/DisassemblyPopup.h>
#include <MiscUtil.h>
#include <QAction>
#include <QApplication>
#include <QCheckBox>
#include <QCoreApplication>
#include <QEvent>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QMessageBox>
#include <QProgressBar>
#include <QPushButton>
#include <QRegularExpression>
#include <QThread>
#include <QTimer>
#include <StringUtil.h>
#include <algorithm>
#include <functional>
#include <numeric>
#include <unordered_set>
#include <utility>

namespace
{
    constexpr duint kColAddress = 0;

    enum StringRefColumn
    {
        ColStrAddress = 0,
        ColStrModule,
        ColStrDisasm,
        ColStrTargetAddress,
        ColStrText,
    };

    enum CallRefColumn
    {
        ColCallAddress = 0,
        ColCallModule,
        ColCallDisasm,
        ColCallDest,
    };

    constexpr int kDrainIntervalMs = 33;
    constexpr size_t kDrainChunkSize = 4096;
    constexpr size_t kMaxRowsPerDrainTick = 32768;
    constexpr qint64 kDrainBudgetMs = 8;
    constexpr size_t kBulkBreakpointConfirmThreshold = 256;
    constexpr unsigned long kRetireWaitMs = 5000;

    void stopViewTimers(SearchListView* view)
    {
        for(auto* timer : view->findChildren<QTimer*>(QString(), Qt::FindDirectChildrenOnly))
            timer->stop();
    }

    bool hasActiveViewTimer(SearchListView* view)
    {
        const auto timers = view->findChildren<QTimer*>(QString(), Qt::FindDirectChildrenOnly);
        return std::ranges::any_of(timers, [](const QTimer* timer) { return timer->isActive(); });
    }
}

class ReferenceView::Table final : public StdTable
{
public:
    explicit Table(const ReferenceSearchKind kind)
        : mKind(kind)
    {
    }

    void setOnReloaded(std::function<void()> callback)
    {
        mOnReloaded = std::move(callback);
    }

    void setStreaming(const bool streaming)
    {
        mStreaming = streaming;
    }

    void reloadData() override
    {
        if(mStreaming)
            AbstractTableView::reloadData(); // NOLINT(bugprone-parent-virtual-call)
        else
            StdTable::reloadData();
        if(mOnReloaded)
            mOnReloaded();
    }

    void appendMatches(std::vector<ReferenceMatch> & chunk)
    {
        if(chunk.empty())
            return;
        const size_t newSize = mData.size() + chunk.size();
        if(mData.capacity() < newSize)
            mData.reserve(std::max(newSize, mData.capacity() * 2));

        for(auto & match : chunk)
        {
            if(mKind == ReferenceSearchKind::StringReferences)
            {
                std::vector<CellData> row(5);
                row[ColStrAddress].text = std::move(match.addressText);
                row[ColStrAddress].userdata = match.address;
                row[ColStrModule].text = std::move(match.module);
                row[ColStrDisasm].text = std::move(match.disasm);
                row[ColStrTargetAddress].text = std::move(match.targetAddressText);
                row[ColStrTargetAddress].userdata = match.targetAddress;
                row[ColStrText].text = std::move(match.info);
                mData.push_back(std::move(row));
            }
            else
            {
                std::vector<CellData> row(4);
                row[ColCallAddress].text = std::move(match.addressText);
                row[ColCallAddress].userdata = match.address;
                row[ColCallModule].text = std::move(match.module);
                row[ColCallDisasm].text = std::move(match.disasm);
                row[ColCallDest].text = std::move(match.info);
                row[ColCallDest].userdata = match.targetAddress;
                mData.push_back(std::move(row));
            }
        }
    }

    void appendRows(std::vector<std::vector<CellData>> && newRows)
    {
        if(newRows.empty())
            return;
        const size_t newSize = mData.size() + newRows.size();
        if(mData.capacity() < newSize)
            mData.reserve(std::max(newSize, mData.capacity() * 2));
        for(auto & row : newRows)
            mData.push_back(std::move(row));
        commitAppendedRows();
    }

    void commitAppendedRows()
    {
        // Bypass StdTable::setRowCount (mData resize loop) and AbstractStdTable::reloadData
        // (full re-sort) while streaming chunks.
        AbstractTableView::setRowCount(static_cast<duint>(mData.size())); // NOLINT(bugprone-parent-virtual-call)
        AbstractTableView::reloadData(); // NOLINT(bugprone-parent-virtual-call)
    }

    void finishAppending()
    {
        mStreaming = false;
        accessibilityTableModelChanged();
        StdTable::reloadData();
        if(mOnReloaded)
            mOnReloaded();
    }

    using RowList = std::vector<std::vector<CellData>>;

    [[nodiscard]] const RowList & rows() const
    {
        return mData;
    }

    void replaceRows(RowList && newRows)
    {
        mData = std::move(newRows);
        StdTable::setRowCount(static_cast<duint>(mData.size()));
    }

    void sortRows(const duint column, const bool ascending) override
    {
        if(column >= mColumnSortFunctions.size() || mData.size() < 2)
            return;

        const bool numericCol = (column == kColAddress) ||
                                (mKind == ReferenceSearchKind::StringReferences && column == ColStrTargetAddress);
        const auto & sortFn = mColumnSortFunctions[column];
        auto rowLess = [column, ascending, numericCol, &sortFn](const auto & a, const auto & b) -> bool
        {
            if(numericCol)
                return ascending ? a[column].userdata < b[column].userdata : b[column].userdata < a[column].userdata;
            return ascending ? sortFn(a[column].text, b[column].text) : sortFn(b[column].text, a[column].text);
        };
        if(std::is_sorted(mData.begin(), mData.end(), rowLess))
            return;

        std::vector<size_t> order(mData.size());
        std::iota(order.begin(), order.end(), 0);
        std::stable_sort(order.begin(), order.end(), [this, &rowLess](const size_t a, const size_t b)
        {
            return rowLess(mData[a], mData[b]);
        });

        std::vector<std::vector<CellData>> sorted(order.size());
        for(size_t i = 0; i < order.size(); ++i)
            sorted[i] = std::move(mData[order[i]]);
        mData = std::move(sorted);

        if(mSelection.firstSelectedIndex < order.size())
        {
            const auto remap = [&order](const duint oldIdx) -> duint
            {
                for(size_t i = 0; i < order.size(); ++i)
                {
                    if(order[i] == oldIdx)
                        return static_cast<duint>(i);
                }
                return 0;
            };
            const duint mapped = remap(mSelection.firstSelectedIndex);
            const bool changed = (mSelection.firstSelectedIndex != mapped ||
                                  mSelection.fromIndex != mapped ||
                                  mSelection.toIndex != mapped);
            mSelection.firstSelectedIndex = mapped;
            mSelection.fromIndex = mapped;
            mSelection.toIndex = mapped;
            if(changed)
            {
                accessibilitySelectionChanged();
                emit selectionChanged(mapped);
            }
        }
    }

protected:
    duint getAddressForPosition(const int x, const int y) override
    {
        if(y <= getHeaderHeight())
            return 0;
        const duint col = getColumnIndexFromX(x);
        const duint row = getTableOffset() + getIndexOffsetFromY(transY(y));
        if(row >= getRowCount())
            return 0;
        if(col == kColAddress)
            return getCellUserdata(row, kColAddress);
        if(mKind == ReferenceSearchKind::IntermodularCalls && col == ColCallDest)
        {
            const duint dest = getCellUserdata(row, ColCallDest);
            if(dest != 0 && DbgFunctions()->MemIsCodePage(dest, false))
                return dest;
        }
        return 0;
    }

private:
    ReferenceSearchKind mKind;
    bool mStreaming = false;
    std::function<void()> mOnReloaded;
};

class ReferenceView::SearchList final : public StdTableSearchList
{
public:
    SearchList(Table* list, Table* searchList)
        : StdTableSearchList(list, searchList)
        , mRefList(list)
        , mRefSearchList(searchList)
    {
    }

    void filter(const QString & filter, const FilterType type, const duint startColumn) override
    {
        mRefSearchList->replaceRows(matchRows(0, filter, type, startColumn));
    }

    bool appendFiltered(const size_t fromRow, const QString & filter, const FilterType type, const duint startColumn)
    {
        auto matched = matchRows(fromRow, filter, type, startColumn);
        if(matched.empty())
            return false;
        mRefSearchList->appendRows(std::move(matched));
        return true;
    }

private:
    [[nodiscard]] Table::RowList matchRows(const size_t fromRow, const QString & filter,
                                           const FilterType type, const duint startColumn) const
    {
        const auto & srcRows = mRefList->rows();
        const auto colCount = static_cast<size_t>(mRefList->getColumnCount());
        const auto startCol = static_cast<size_t>(startColumn);
        Table::RowList matched;
        if(startCol >= colCount || fromRow >= srcRows.size())
            return matched;

        if(type == FilterRegexCaseSensitive || type == FilterRegexCaseInsensitive)
        {
            QRegularExpression::PatternOptions opts = QRegularExpression::UseUnicodePropertiesOption;
            if(type == FilterRegexCaseInsensitive)
                opts |= QRegularExpression::CaseInsensitiveOption;
            const QRegularExpression regex(filter, opts);
            if(!regex.isValid())
                return matched;
            for(size_t r = fromRow; r < srcRows.size(); ++r)
            {
                const auto & row = srcRows[r];
                const size_t limit = std::min(colCount, row.size());
                for(size_t c = startCol; c < limit; ++c)
                {
                    if(row[c].text.contains(regex))
                    {
                        matched.push_back(row);
                        break;
                    }
                }
            }
        }
        else
        {
            const bool startsWith = (type == FilterStartsWithTextCaseSensitive ||
                                     type == FilterStartsWithTextCaseInsensitive);
            const Qt::CaseSensitivity cs = (type == FilterStartsWithTextCaseSensitive ||
                                            type == FilterContainsTextCaseSensitive)
                                           ? Qt::CaseSensitive
                                           : Qt::CaseInsensitive;
            for(size_t r = fromRow; r < srcRows.size(); ++r)
            {
                const auto & row = srcRows[r];
                const size_t limit = std::min(colCount, row.size());
                for(size_t c = startCol; c < limit; ++c)
                {
                    const bool hit = startsWith
                                     ? row[c].text.startsWith(filter, cs)
                                     : row[c].text.contains(filter, cs);
                    if(hit)
                    {
                        matched.push_back(row);
                        break;
                    }
                }
            }
        }
        return matched;
    }

    Table* mRefList;
    Table* mRefSearchList;
};

ReferenceView::ReferenceView(Architecture* architecture, DbgAdapter* adapter,
                             const ReferenceSearchKind kind, QWidget* parent)
    : ReferenceView(architecture, adapter, kind,
                    new SearchList(new Table(kind), new Table(kind)), parent)
{
}

ReferenceView::ReferenceView(Architecture* architecture, DbgAdapter* adapter,
                             const ReferenceSearchKind kind, SearchList* searchList, QWidget* parent)
    : StdSearchListView(parent, true, false, searchList)
    , mAdapter(adapter)
    , mKind(kind)
    , mMainTable(dynamic_cast<Table*>(stdList()))
    , mSearchTable(dynamic_cast<Table*>(stdSearchList()))
    , mRefSearchList(searchList)
{
    enableMultiSelection(true);
    setAddressColumn(0, false);
    stdList()->setAddressLabel(false);
    stdSearchList()->setAddressLabel(false);
    setupColumns();

    mSearchBox = findChild<QLineEdit*>();
    for(auto* cb : findChildren<QCheckBox*>())
    {
        if(cb->isTristate())
        {
            mRegexBox = cb;
            break;
        }
    }

    auto* progressBarRow = new QWidget(this);
    auto* progressLayout = new QHBoxLayout(progressBarRow);
    progressLayout->setContentsMargins(2, 0, 2, 0);
    progressLayout->setSpacing(6);

    mProgress = new QProgressBar(progressBarRow);
    mProgress->setRange(0, 100);
    mProgress->setValue(0);
    mProgress->setTextVisible(true);
    mProgress->setAlignment(Qt::AlignCenter);
    mProgress->setMaximumHeight(16);
    progressLayout->addWidget(mProgress, 1);

    mCancelButton = new QPushButton(tr("Cancel"), progressBarRow);
    mCancelButton->setMaximumHeight(20);
    mCancelButton->setVisible(false);
    connect(mCancelButton, &QPushButton::clicked, this, &ReferenceView::cancelScan);
    progressLayout->addWidget(mCancelButton);

    mCountLabel = new QLabel(QStringLiteral("0"), progressBarRow);
    mCountLabel->setAlignment(Qt::AlignCenter);
    mCountLabel->setMaximumHeight(16);
    mCountLabel->setMinimumWidth(48);
    mCountLabel->setContentsMargins(4, 0, 4, 0);
    progressLayout->addWidget(mCountLabel);

    layout()->addWidget(progressBarRow);

    setupActions();

    auto onReloaded = [this] { updateCountLabel(); };
    mMainTable->setOnReloaded(onReloaded);
    mSearchTable->setOnReloaded(onReloaded);

    connect(this, &SearchListView::listContextMenuSignal, this, &ReferenceView::onContextMenu);
    connect(this, &SearchListView::enterPressedSignal, this, &ReferenceView::onFollowDisasm);
    connect(this, &SearchListView::emptySearchResult, this, &ReferenceView::updateCountLabel);
    connect(mMainTable, &AbstractStdTable::sortChangedSignal, this, [this]
    {
        dismissPopups();
        if(mMainTable->getRowCount() > 0)
            mMainTable->scrollSelect(mMainTable->getInitialSelection());
    });
    connect(mSearchTable, &AbstractStdTable::sortChangedSignal, this, [this]
    {
        dismissPopups();
        if(mSearchTable->getRowCount() > 0)
            mSearchTable->scrollSelect(mSearchTable->getInitialSelection());
    });
    if(mSearchBox)
        connect(mSearchBox, &QLineEdit::textEdited, this, [this] { dismissPopups(); });

    mDrainTimer = new QTimer(this);
    mDrainTimer->setInterval(kDrainIntervalMs);
    connect(mDrainTimer, &QTimer::timeout, this, &ReferenceView::drainPending);

    new DisassemblyPopup(stdList(), architecture);
    new DisassemblyPopup(stdSearchList(), architecture);
}

ReferenceView::~ReferenceView()
{
    dismissPopups();
    if(mDrainTimer)
        mDrainTimer->stop();
    stopViewTimers(this);
    if(mCancelled)
        mCancelled->store(true, std::memory_order_relaxed);
    if(mWorker)
    {
        mWorker->wait();
        delete mWorker;
        mWorker = nullptr;
    }
    // Wait for any SearchListView FlickerThread child before QObject destroys widgets/threads.
    for(auto* thread : findChildren<QThread*>())
        thread->wait();
}

void ReferenceView::setupColumns()
{
    const int charwidth = getCharWidth();
    const int addrWidth = 8 + charwidth * 2 * static_cast<int>(sizeof(duint));

    if(mKind == ReferenceSearchKind::StringReferences)
    {
        addColumnAt(addrWidth, tr("Address"), true, {}, StdTable::SortBy::AsHex);
        addColumnAt(8 + charwidth * 20, tr("Module"), true);
        addColumnAt(8 + charwidth * 48, tr("Disassembly"), true);
        addColumnAt(addrWidth, tr("String Address"), true, {}, StdTable::SortBy::AsHex);
        addColumnAt(8 + charwidth * 64, tr("String"), true);
        setSearchStartCol(0);
    }
    else
    {
        addColumnAt(addrWidth, tr("Address"), true, {}, StdTable::SortBy::AsHex);
        addColumnAt(8 + charwidth * 20, tr("Module"), true);
        addColumnAt(8 + charwidth * 48, tr("Disassembly"), true);
        addColumnAt(8 + charwidth * 40, tr("Destination"), true);
        setSearchStartCol(0);
    }
}

void ReferenceView::setupActions()
{
    mFollowDisasmAction = new QAction(DIcon("processor64"), tr("&Follow in Disassembler"), this);
    connect(mFollowDisasmAction, &QAction::triggered, this, &ReferenceView::onFollowDisasm);

    mFollowDisasmAndDumpAction = new QAction(DIcon("processor64"), tr("Follow in Disassembler and &Dump"), this);
    connect(mFollowDisasmAndDumpAction, &QAction::triggered, this, &ReferenceView::onFollowDisasmAndDump);

    mFollowTargetDumpAction = new QAction(DIcon("dump"), tr("Follow &String in Dump"), this);
    connect(mFollowTargetDumpAction, &QAction::triggered, this, &ReferenceView::onFollowTargetInDump);

    mFollowDestAction = new QAction(DIcon("processor64"), tr("Follow &Destination in Disassembler"), this);
    connect(mFollowDestAction, &QAction::triggered, this, &ReferenceView::onFollowDestination);

    mFollowAddrDumpAction = new QAction(DIcon("dump"), tr("Follow in D&ump"), this);
    connect(mFollowAddrDumpAction, &QAction::triggered, this, &ReferenceView::onFollowAddressInDump);

    mToggleBpAction = new QAction(DIcon("breakpoint_toggle"), tr("Toggle &Breakpoint"), this);
    mToggleBpAction->setShortcut(ConfigShortcut("ActionToggleBreakpoint"));
    mToggleBpAction->setShortcutContext(Qt::WidgetWithChildrenShortcut);
    addAction(mToggleBpAction);
    connect(mToggleBpAction, &QAction::triggered, this, &ReferenceView::onToggleBreakpoint);

    mSetBpAllAction = new QAction(DIcon("breakpoint_seton_all_commands"), tr("Set breakpoint on all commands"), this);
    connect(mSetBpAllAction, &QAction::triggered, this, &ReferenceView::onSetBreakpointAll);

    mRemoveBpAllAction = new QAction(DIcon("breakpoint_remove_all_commands"), tr("Remove breakpoint on all commands"), this);
    connect(mRemoveBpAllAction, &QAction::triggered, this, &ReferenceView::onRemoveBreakpointAll);

    mCopyAddressAction = new QAction(DIcon("copy"), tr("Copy &Address"), this);
    mCopyAddressAction->setShortcut(ConfigShortcut("ActionCopyAddress"));
    mCopyAddressAction->setShortcutContext(Qt::WidgetWithChildrenShortcut);
    addAction(mCopyAddressAction);
    connect(mCopyAddressAction, &QAction::triggered, this, &ReferenceView::onCopyAddress);

    const QString copyInfoTitle = (mKind == ReferenceSearchKind::StringReferences)
                                  ? tr("Copy &String")
                                  : tr("Copy &Destination");
    mCopyInfoAction = new QAction(DIcon("copy"), copyInfoTitle, this);
    connect(mCopyInfoAction, &QAction::triggered, this, &ReferenceView::onCopyInfo);

    mCopyLineAction = new QAction(DIcon("copy"), tr("Copy &Line"), this);
    connect(mCopyLineAction, &QAction::triggered, this, &ReferenceView::onCopyLine);
}

void ReferenceView::startSearch(const ReferenceSearchScope scope, const duint anchorAddress, const duint anchorSize)
{
    cancelScan();
    mDrainTimer->stop();
    stopViewTimers(this);
    if(mWorker)
    {
        mWorker->wait();
        delete mWorker;
        mWorker = nullptr;
    }

    dismissPopups();
    clearFilter();
    mMainTable->setStreaming(false);
    mMainTable->setRowCount(0);
    mMainTable->setSingleSelection(0);
    mMainTable->setTableOffset(0);
    mMainTable->reloadData();
    mSearchTable->setRowCount(0);
    mSearchTable->setSingleSelection(0);
    mSearchTable->setTableOffset(0);
    mSearchTable->reloadData();
    updateCountLabel();

    mCancelled = std::make_shared<std::atomic<bool>>(false);
    mPending = std::make_shared<PendingState>();
    mScanning = true;
    mMainTable->setStreaming(true);
    mSearchTable->setStreaming(true);
    mFilterNeedsFullRefresh = false;

    mProgress->setValue(0);
    mProgress->setFormat(tr("Preparing..."));
    mCancelButton->setEnabled(true);
    mCancelButton->setText(tr("Cancel"));
    mCancelButton->setVisible(true);

    auto cancelled = mCancelled;
    auto pending = mPending;
    DbgAdapter* adapter = mAdapter;
    const ReferenceSearchKind kind = mKind;
    const uint64_t expectedGeneration = adapter ? adapter->sessionGeneration() : 0;

    mWorker = QThread::create([adapter, kind, scope, anchorAddress, anchorSize, expectedGeneration, cancelled, pending]()
    {
        QElapsedTimer timer;
        timer.start();

        const std::vector<ReferenceScanRange> ranges = collectReferenceScanRanges(
                adapter, kind, scope, anchorAddress, anchorSize, *cancelled, expectedGeneration);

        if(cancelled->load(std::memory_order_relaxed))
        {
            std::lock_guard lock(pending->mutex);
            pending->preparing = false;
            pending->status = ReferenceScanStatus::Cancelled;
            pending->finished = true;
            pending->elapsedMs = timer.elapsed();
            return;
        }

        if(!adapter || !adapter->isActive() || adapter->sessionGeneration() != expectedGeneration)
        {
            std::lock_guard lock(pending->mutex);
            pending->preparing = false;
            pending->status = ReferenceScanStatus::Aborted;
            pending->finished = true;
            pending->elapsedMs = timer.elapsed();
            return;
        }

        if(ranges.empty())
        {
            std::lock_guard lock(pending->mutex);
            pending->preparing = false;
            pending->noRanges = true;
            pending->status = ReferenceScanStatus::Completed;
            pending->finished = true;
            pending->elapsedMs = timer.elapsed();
            return;
        }

        {
            std::lock_guard lock(pending->mutex);
            pending->preparing = false;
        }

        const ReferenceScanStatus status = scanReferences(
                                               adapter, kind, ranges, *cancelled, expectedGeneration,
                                               [pending, cancelled](const int percent, const QString & taskName, std::vector<ReferenceMatch> && batch)
        {
            if(cancelled->load(std::memory_order_relaxed))
                return;
            std::lock_guard lock(pending->mutex);
            for(auto & m : batch)
                pending->queue.push_back(std::move(m));
            pending->percent = percent;
            if(!taskName.isEmpty())
                pending->taskName = taskName;
        });

        std::lock_guard lock(pending->mutex);
        pending->status = status;
        pending->finished = true;
        pending->elapsedMs = timer.elapsed();
    });
    mWorker->start();
    mDrainTimer->start();
}

void ReferenceView::cancelScan()
{
    if(mCancelled)
        mCancelled->store(true, std::memory_order_relaxed);
    if(mScanning && mCancelButton)
    {
        mCancelButton->setEnabled(false);
        mCancelButton->setText(tr("Cancelling..."));
    }
}

QThread* ReferenceView::takeWorker()
{
    cancelScan();
    if(mDrainTimer)
        mDrainTimer->stop();
    stopViewTimers(this);
    mScanning = false;
    mMainTable->setStreaming(false);
    mSearchTable->setStreaming(false);
    mPending.reset();
    return std::exchange(mWorker, nullptr);
}

void ReferenceView::focusSearchBox()
{
    if(mSearchBox)
        mSearchBox->setFocus();
}

bool ReferenceView::isScanning() const
{
    return mScanning;
}

duint ReferenceView::matchCount() const
{
    return mMainTable->getRowCount();
}

void ReferenceView::drainPending()
{
    if(!mPending)
    {
        mDrainTimer->stop();
        return;
    }

    const bool wasEmpty = mMainTable->getRowCount() == 0;
    const size_t prevRowCount = mMainTable->rows().size();
    size_t drained = 0;

    QString taskName;
    int percent = 0;
    bool preparing = false;
    bool finished = false;
    ReferenceScanStatus status = ReferenceScanStatus::Completed;
    bool noRanges = false;
    qint64 elapsedMs = 0;
    bool queueEmpty = true;

    QElapsedTimer budget;
    budget.start();
    std::vector<ReferenceMatch> chunk;

    do
    {
        chunk.clear();
        {
            std::lock_guard lock(mPending->mutex);
            preparing = mPending->preparing;
            percent = mPending->percent;
            taskName = mPending->taskName;
            finished = mPending->finished;
            status = mPending->status;
            if(status == ReferenceScanStatus::Completed && mCancelled && mCancelled->load(std::memory_order_relaxed))
                status = ReferenceScanStatus::Cancelled;
            noRanges = mPending->noRanges;
            elapsedMs = mPending->elapsedMs;

            if(status != ReferenceScanStatus::Completed)
            {
                mPending->queue.clear();
            }
            else if(!mPending->queue.empty())
            {
                const size_t take = std::min({mPending->queue.size(), kDrainChunkSize, kMaxRowsPerDrainTick - drained});
                chunk.reserve(take);
                for(size_t i = 0; i < take; ++i)
                {
                    chunk.push_back(std::move(mPending->queue.front()));
                    mPending->queue.pop_front();
                }
            }
            queueEmpty = mPending->queue.empty();
        }

        if(chunk.empty())
            break;

        mMainTable->appendMatches(chunk);
        drained += chunk.size();
    }
    while(!queueEmpty && status == ReferenceScanStatus::Completed &&
            drained < kMaxRowsPerDrainTick && budget.elapsed() < kDrainBudgetMs);

    if(drained > 0)
    {
        mMainTable->commitAppendedRows();
        if(wasEmpty && mMainTable->getRowCount() > 0)
        {
            mMainTable->setSingleSelection(0);
            mMainTable->setTableOffset(0);
        }

        // Incrementally filter only the newly appended rows so live browsing never snaps scroll/selection.
        const bool filtering = mCurList == stdSearchList() && mSearchBox && !mSearchBox->text().isEmpty();
        if(filtering && mRefSearchList)
        {
            if(hasActiveViewTimer(this))
            {
                mFilterNeedsFullRefresh = true;
            }
            else
            {
                auto filterType = AbstractSearchList::FilterContainsTextCaseInsensitive;
                if(mRegexBox)
                {
                    if(mRegexBox->checkState() == Qt::PartiallyChecked)
                        filterType = AbstractSearchList::FilterRegexCaseInsensitive;
                    else if(mRegexBox->checkState() == Qt::Checked)
                        filterType = AbstractSearchList::FilterRegexCaseSensitive;
                }
                const bool searchWasEmpty = mSearchTable->getRowCount() == 0;
                if(mRefSearchList->appendFiltered(prevRowCount, mSearchBox->text(), filterType, 0) &&
                        searchWasEmpty && mSearchTable->getRowCount() > 0)
                {
                    mSearchTable->setSingleSelection(0);
                    mSearchTable->setTableOffset(0);
                }
            }
        }
        else if(mSearchBox && !mSearchBox->text().isEmpty())
        {
            mFilterNeedsFullRefresh = true;
        }
    }

    if(preparing)
    {
        mProgress->setValue(0);
        mProgress->setFormat(tr("Preparing..."));
    }
    else
    {
        const int clamped = std::clamp(percent, 0, 100);
        mProgress->setValue(clamped);
        if(!taskName.isEmpty() && (!finished || !queueEmpty))
            mProgress->setFormat(QStringLiteral("%1 %2%").arg(taskName).arg(clamped));
        else
            mProgress->setFormat(tr("Total Progress %1%").arg(clamped));
    }
    updateCountLabel();

    if(finished && (queueEmpty || status != ReferenceScanStatus::Completed))
    {
        mDrainTimer->stop();
        finishScan(status, noRanges, elapsedMs);
    }
}

void ReferenceView::joinCompletedWorker()
{
    if(mWorker)
    {
        mWorker->wait();
        delete mWorker;
        mWorker = nullptr;
    }
    mPending.reset();
    mCancelled.reset();
}

void ReferenceView::finishScan(const ReferenceScanStatus status, const bool noRanges, const qint64 elapsedMs)
{
    mScanning = false;
    mCancelButton->setVisible(false);
    joinCompletedWorker();

    dismissPopups();
    mMainTable->finishAppending();
    mSearchTable->finishAppending();

    if(mFilterNeedsFullRefresh && mSearchBox && !mSearchBox->text().isEmpty())
    {
        refreshSearchList();
        mFilterNeedsFullRefresh = false;
    }

    const bool cancelled = (status == ReferenceScanStatus::Cancelled);
    const bool aborted = (status == ReferenceScanStatus::Aborted);
    if(cancelled)
    {
        mProgress->setFormat(tr("Cancelled (%1%)").arg(mProgress->value()));
    }
    else if(aborted)
    {
        mProgress->setFormat(tr("Aborted (%1%)").arg(mProgress->value()));
    }
    else if(noRanges)
    {
        mProgress->setValue(100);
        mProgress->setFormat(tr("No executable code found"));
    }
    else
    {
        mProgress->setValue(100);
        mProgress->setFormat(tr("Done (%1 ms)").arg(elapsedMs));
    }

    const int count = static_cast<int>(mMainTable->getRowCount());
    updateCountLabel();

    const QString noun = (mKind == ReferenceSearchKind::StringReferences)
                         ? tr("string reference(s)")
                         : tr("intermodular call(s)");
    if(cancelled)
        emit logMessage(tr("[x64dbg] Search cancelled (%1 %2 found in %3 ms)").arg(count).arg(noun).arg(elapsedMs));
    else if(aborted)
        emit logMessage(tr("[x64dbg] Search aborted (%1 %2 found before session changed)").arg(count).arg(noun));
    else if(noRanges)
        emit logMessage(tr("[x64dbg] No executable code range found to search"));
    else
        emit logMessage(tr("[x64dbg] Found %1 %2 in %3 ms").arg(count).arg(noun).arg(elapsedMs));
    emit scanFinished(count, cancelled || aborted);
}

void ReferenceView::updateCountLabel()
{
    const duint total = mMainTable->getRowCount();
    if(mCurList == stdSearchList())
        mCountLabel->setText(QStringLiteral("%1 / %2").arg(stdSearchList()->getRowCount()).arg(total));
    else
        mCountLabel->setText(QString::number(total));
}

void ReferenceView::refreshViewport()
{
    stdList()->updateViewport();
    stdSearchList()->updateViewport();
}

void ReferenceView::dismissPopups()
{
    // Send QEvent::Leave so DisassemblyPopup stops its hover timer as well as hiding.
    QEvent leave(QEvent::Leave);
    QCoreApplication::sendEvent(stdList(), &leave);
    QCoreApplication::sendEvent(stdSearchList(), &leave);
}

std::vector<duint> ReferenceView::selectedRows() const
{
    std::vector<duint> rows;
    const duint count = mCurList->getRowCount();
    if(count == 0)
        return rows;
    const QList<duint> sel = mCurList->getSelection();
    rows.reserve(static_cast<size_t>(sel.size()));
    for(const duint r : sel)
    {
        if(r < count)
            rows.push_back(r);
    }
    return rows;
}

duint ReferenceView::primaryRowAddress(duint & rowOut) const
{
    rowOut = 0;
    if(mCurList->getRowCount() == 0)
        return 0;
    const duint row = mCurList->getInitialSelection();
    if(row >= mCurList->getRowCount())
        return 0;
    rowOut = row;
    return mCurList->getCellUserdata(row, kColAddress);
}

void ReferenceView::onContextMenu(QMenu* menu)
{
    duint row = 0;
    const duint addr = primaryRowAddress(row);
    if(addr == 0 || !mAdapter || !mAdapter->isActive())
        return;

    menu->addAction(mFollowDisasmAction);
    if(mKind == ReferenceSearchKind::StringReferences)
    {
        menu->addAction(mFollowDisasmAndDumpAction);
        menu->addAction(mFollowTargetDumpAction);
    }
    else
    {
        const duint dest = mCurList->getCellUserdata(row, ColCallDest);
        if(dest != 0)
        {
            if(mAdapter->isCodePtr(dest))
            {
                mFollowDestAction->setIcon(DIcon("processor64"));
                mFollowDestAction->setText(tr("Follow &Destination in Disassembler"));
            }
            else
            {
                mFollowDestAction->setIcon(DIcon("dump"));
                mFollowDestAction->setText(tr("Follow &Destination in Dump"));
            }
            menu->addAction(mFollowDestAction);
        }
    }
    menu->addAction(mFollowAddrDumpAction);
    menu->addSeparator();
    menu->addAction(mToggleBpAction);
    menu->addAction(mSetBpAllAction);
    menu->addAction(mRemoveBpAllAction);
    menu->addSeparator();
    menu->addAction(mCopyAddressAction);
    menu->addAction(mCopyInfoAction);
    menu->addAction(mCopyLineAction);
}

void ReferenceView::onFollowDisasm()
{
    duint row = 0;
    const duint addr = primaryRowAddress(row);
    if(addr != 0 && mAdapter && mAdapter->isActive() && mAdapter->isValidPtr(addr))
        emit followDisasmRequested(addr);
}

void ReferenceView::onFollowDisasmAndDump()
{
    duint row = 0;
    const duint addr = primaryRowAddress(row);
    if(addr == 0 || !mAdapter || !mAdapter->isActive())
        return;
    if(mKind == ReferenceSearchKind::StringReferences)
    {
        const duint strAddr = mCurList->getCellUserdata(row, ColStrTargetAddress);
        if(strAddr != 0 && mAdapter->isValidPtr(strAddr))
            emit followDumpRequested(strAddr);
    }
    if(mAdapter->isValidPtr(addr))
        emit followDisasmRequested(addr);
}

void ReferenceView::onFollowTargetInDump()
{
    duint row = 0;
    if(primaryRowAddress(row) == 0 || !mAdapter || !mAdapter->isActive())
        return;
    if(mKind != ReferenceSearchKind::StringReferences)
        return;
    const duint strAddr = mCurList->getCellUserdata(row, ColStrTargetAddress);
    if(strAddr != 0 && mAdapter->isValidPtr(strAddr))
        emit followDumpRequested(strAddr);
}

void ReferenceView::onFollowDestination()
{
    duint row = 0;
    if(primaryRowAddress(row) == 0 || !mAdapter || !mAdapter->isActive())
        return;
    if(mKind != ReferenceSearchKind::IntermodularCalls)
        return;
    const duint dest = mCurList->getCellUserdata(row, ColCallDest);
    if(dest == 0 || !mAdapter->isValidPtr(dest))
        return;
    if(mAdapter->isCodePtr(dest))
        emit followDisasmRequested(dest);
    else
        emit followDumpRequested(dest);
}

void ReferenceView::onFollowAddressInDump()
{
    duint row = 0;
    const duint addr = primaryRowAddress(row);
    if(addr != 0 && mAdapter && mAdapter->isActive() && mAdapter->isValidPtr(addr))
        emit followDumpRequested(addr);
}

void ReferenceView::onToggleBreakpoint()
{
    if(!mAdapter || !mAdapter->isActive())
        return;
    const auto rows = selectedRows();
    std::unordered_set<duint> seen;
    seen.reserve(rows.size());
    std::vector<duint> addrs;
    addrs.reserve(rows.size());
    for(const duint row : rows)
    {
        const duint addr = mCurList->getCellUserdata(row, kColAddress);
        if(addr != 0 && seen.insert(addr).second)
            addrs.push_back(addr);
    }
    if(addrs.size() > kBulkBreakpointConfirmThreshold)
    {
        const auto reply = QMessageBox::question(
                               this, tr("Toggle Breakpoints"),
                               tr("Toggle breakpoints on %1 unique addresses?").arg(addrs.size()),
                               QMessageBox::Yes | QMessageBox::No, QMessageBox::No);
        if(reply != QMessageBox::Yes)
            return;
    }
    if(!mAdapter || !mAdapter->isActive())
        return;
    mAdapter->toggleBreakpoints(addrs);
    refreshViewport();
}

void ReferenceView::onSetBreakpointAll()
{
    if(!mAdapter || !mAdapter->isActive())
        return;
    const duint rows = mCurList->getRowCount();
    std::unordered_set<duint> seen;
    seen.reserve(static_cast<size_t>(rows));
    std::vector<duint> addrs;
    addrs.reserve(static_cast<size_t>(rows));
    for(duint r = 0; r < rows; ++r)
    {
        const duint addr = mCurList->getCellUserdata(r, kColAddress);
        if(addr != 0 && seen.insert(addr).second)
            addrs.push_back(addr);
    }
    if(addrs.size() > kBulkBreakpointConfirmThreshold)
    {
        const auto reply = QMessageBox::question(
                               this, tr("Set Breakpoints"),
                               tr("Set breakpoints on %1 unique addresses?").arg(addrs.size()),
                               QMessageBox::Yes | QMessageBox::No, QMessageBox::No);
        if(reply != QMessageBox::Yes)
            return;
    }
    if(!mAdapter || !mAdapter->isActive())
        return;
    mAdapter->setBreakpoints(addrs);
    refreshViewport();
}

void ReferenceView::onRemoveBreakpointAll()
{
    if(!mAdapter || !mAdapter->isActive())
        return;
    const duint rows = mCurList->getRowCount();
    std::unordered_set<duint> seen;
    seen.reserve(static_cast<size_t>(rows));
    std::vector<duint> addrs;
    for(duint r = 0; r < rows; ++r)
    {
        const duint addr = mCurList->getCellUserdata(r, kColAddress);
        if(addr != 0 && seen.insert(addr).second && mAdapter->hasBreakpoint(addr))
            addrs.push_back(addr);
    }
    if(addrs.size() > kBulkBreakpointConfirmThreshold)
    {
        const auto reply = QMessageBox::question(
                               this, tr("Remove Breakpoints"),
                               tr("Remove %1 breakpoints?").arg(addrs.size()),
                               QMessageBox::Yes | QMessageBox::No, QMessageBox::No);
        if(reply != QMessageBox::Yes)
            return;
    }
    if(!mAdapter || !mAdapter->isActive())
        return;
    mAdapter->deleteBreakpoints(addrs);
    refreshViewport();
}

void ReferenceView::onCopyAddress()
{
    QStringList lines;
    for(const duint row : selectedRows())
        lines.push_back(mCurList->getCellContent(row, kColAddress));
    if(!lines.isEmpty())
        Bridge::CopyToClipboard(lines.join(QLatin1Char('\n')));
}

void ReferenceView::onCopyInfo()
{
    const duint col = (mKind == ReferenceSearchKind::StringReferences)
                      ? static_cast<duint>(ColStrText)
                      : static_cast<duint>(ColCallDest);
    QStringList lines;
    for(const duint row : selectedRows())
        lines.push_back(mCurList->getCellContent(row, col));
    if(!lines.isEmpty())
        Bridge::CopyToClipboard(lines.join(QLatin1Char('\n')));
}

void ReferenceView::onCopyLine()
{
    QStringList lines;
    const duint colCount = mCurList->getColumnCount();
    for(const duint row : selectedRows())
    {
        QStringList cols;
        for(duint c = 0; c < colCount; ++c)
            cols.push_back(mCurList->getCellContent(row, c));
        lines.push_back(cols.join(QLatin1Char('\t')));
    }
    if(!lines.isEmpty())
        Bridge::CopyToClipboard(lines.join(QLatin1Char('\n')));
}

// ReferenceManager

ReferenceManager::ReferenceManager(Architecture* architecture, DbgAdapter* adapter, QWidget* parent)
    : QTabWidget(parent)
    , mArchitecture(architecture)
    , mAdapter(adapter)
{
    setMovable(true);
    setTabsClosable(true);
    setDocumentMode(true);

    mCloseAllTabs = new QPushButton(this);
    mCloseAllTabs->setIcon(DIcon("close-all-tabs"));
    mCloseAllTabs->setToolTip(tr("Close All Tabs"));
    mCloseAllTabs->setFlat(true);
    connect(mCloseAllTabs, &QPushButton::clicked, this, &ReferenceManager::closeAllTabs);
    setCornerWidget(mCloseAllTabs, Qt::TopLeftCorner);

    connect(this, &QTabWidget::tabCloseRequested, this, &ReferenceManager::closeTab);
}

ReferenceManager::~ReferenceManager()
{
    clearTabs();
    const auto pending = std::exchange(mRetiringViews, {});
    for(const QPointer<ReferenceView> & ptr : pending)
        delete ptr.data();
    waitForRetiringWorkers(kRetireWaitMs);
}

bool ReferenceManager::waitForRetiringWorkers(const unsigned long timeoutMs)
{
    QElapsedTimer timer;
    timer.start();
    bool allFinished = true;
    for(auto i = mRetiringWorkers.size(); i-- > 0;)
    {
        QThread* worker = mRetiringWorkers[i].data();
        if(!worker)
        {
            mRetiringWorkers.removeAt(i);
            continue;
        }
        const qint64 elapsed = timer.elapsed();
        const unsigned long rem = elapsed < static_cast<qint64>(timeoutMs)
                                  ? static_cast<unsigned long>(static_cast<qint64>(timeoutMs) - elapsed)
                                  : 0;
        if(worker->isFinished() || worker->wait(rem))
        {
            delete worker;
            mRetiringWorkers.removeAt(i);
        }
        else
        {
            allFinished = false;
        }
    }
    return allFinished;
}

ReferenceView* ReferenceManager::currentReferenceView() const
{
    return qobject_cast<ReferenceView*>(currentWidget());
}

bool ReferenceManager::startSearch(const ReferenceSearchKind kind, const ReferenceSearchScope scope,
                                   const duint anchorAddress, const duint anchorSize)
{
    if(!mAdapter || !mAdapter->isActive())
        return false;

    const QString title = referenceSearchTitle(mAdapter, kind, scope, anchorAddress);
    auto* view = new ReferenceView(mArchitecture, mAdapter, kind, this);
    view->setAccessibleName(title);
    connect(view, &ReferenceView::followDisasmRequested, this, &ReferenceManager::followDisasmRequested);
    connect(view, &ReferenceView::followDumpRequested, this, &ReferenceManager::followDumpRequested);
    connect(view, &ReferenceView::logMessage, this, &ReferenceManager::logMessage);

    insertTab(0, view, title);
    setCurrentIndex(0);
    view->startSearch(scope, anchorAddress, anchorSize);
    view->focusSearchBox();
    return true;
}

void ReferenceManager::retireWorker(QThread* worker)
{
    if(!worker)
        return;
    if(worker->isFinished())
    {
        delete worker;
        return;
    }
    const QPointer<QThread> ptr(worker);
    mRetiringWorkers.push_back(ptr);
    connect(worker, &QThread::finished, this, [this, ptr]
    {
        mRetiringWorkers.removeAll(ptr);
        if(ptr)
            ptr->deleteLater();
    });
    if(worker->isFinished())
    {
        mRetiringWorkers.removeAll(ptr);
        delete worker;
    }
}

void ReferenceManager::retireView(ReferenceView* view)
{
    if(!view)
        return;
    if(QWidget* popup = QApplication::activePopupWidget(); popup && (popup == view || view->isAncestorOf(popup)))
        popup->close();
    retireWorker(view->takeWorker());
    view->hide();
    view->setParent(nullptr);
    const QPointer<ReferenceView> ptr(view);
    mRetiringViews.push_back(ptr);
    connect(view, &QObject::destroyed, this, [this, ptr] { mRetiringViews.removeAll(ptr); });
    view->deleteLater();
}

void ReferenceManager::closeTab(const int index)
{
    if(index < 0 || index >= count())
        return;
    auto* view = qobject_cast<ReferenceView*>(widget(index));
    removeTab(index);
    retireView(view);
    if(count() == 0)
        emit showCpuRequested();
}

void ReferenceManager::clearTabs()
{
    // Cancel every active scan first so all workers abort in parallel.
    for(int i = 0; i < count(); ++i)
    {
        if(auto* view = qobject_cast<ReferenceView*>(widget(i)))
            view->cancelScan();
    }
    while(count() > 0)
    {
        auto* view = qobject_cast<ReferenceView*>(widget(0));
        removeTab(0);
        retireView(view);
    }
}

void ReferenceManager::closeAllTabs()
{
    const bool hadTabs = count() > 0;
    clearTabs();
    if(hadTabs)
        emit showCpuRequested();
}

void ReferenceManager::onSessionEnded()
{
    clearTabs();
}

void ReferenceManager::onBreakpointsChanged()
{
    for(int i = 0; i < count(); ++i)
    {
        if(auto* view = qobject_cast<ReferenceView*>(widget(i)))
            view->refreshViewport();
    }
}

void ReferenceManager::onSymbolsUpdated()
{
    for(int i = 0; i < count(); ++i)
    {
        if(auto* view = qobject_cast<ReferenceView*>(widget(i)))
            view->refreshViewport();
    }
}
