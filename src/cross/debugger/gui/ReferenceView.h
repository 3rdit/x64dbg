#pragma once

#include <BasicView/StdSearchListView.h>
#include <QElapsedTimer>
#include <QList>
#include <QPointer>
#include <QTabWidget>
#include <atomic>
#include <deque>
#include <memory>
#include <mutex>
#include <vector>

#include "core/DbgAdapter.h"
#include "core/ReferenceScanner.h"

class Architecture;
class QAction;
class QCheckBox;
class QLabel;
class QLineEdit;
class QMenu;
class QProgressBar;
class QPushButton;
class QThread;
class QTimer;

class ReferenceView : public StdSearchListView
{
    Q_OBJECT

public:
    ReferenceView(Architecture* architecture, DbgAdapter* adapter,
                  ReferenceSearchKind kind, QWidget* parent = nullptr);
    ~ReferenceView() override;

    void startSearch(ReferenceSearchScope scope, duint anchorAddress, duint anchorSize = 0);
    void cancelScan();
    void focusSearchBox();
    void refreshViewport();
    [[nodiscard]] QThread* takeWorker();

    [[nodiscard]] bool isScanning() const;
    [[nodiscard]] duint matchCount() const;

signals:
    void followDisasmRequested(duint address);
    void followDumpRequested(duint address);
    void logMessage(const QString & msg);
    void scanFinished(int totalMatches, bool cancelled);

private slots:
    void onContextMenu(QMenu* menu);
    void onFollowDisasm();
    void onFollowDisasmAndDump();
    void onFollowTargetInDump();
    void onFollowDestination();
    void onFollowAddressInDump();
    void onToggleBreakpoint();
    void onSetBreakpointAll();
    void onRemoveBreakpointAll();
    void onCopyAddress();
    void onCopyInfo();
    void onCopyLine();
    void drainPending();

private:
    class Table;
    class SearchList;
    struct PendingState
    {
        std::mutex mutex;
        std::deque<ReferenceMatch> queue;
        QString taskName;
        int percent = 0;
        bool preparing = true;
        bool finished = false;
        ReferenceScanStatus status = ReferenceScanStatus::Completed;
        bool noRanges = false;
        qint64 elapsedMs = 0;
    };

    ReferenceView(Architecture* architecture, DbgAdapter* adapter,
                  ReferenceSearchKind kind, SearchList* searchList, QWidget* parent);

    void setupColumns();
    void setupActions();
    void finishScan(ReferenceScanStatus status, bool noRanges, qint64 elapsedMs);
    void joinCompletedWorker();
    void updateCountLabel();
    void dismissPopups();
    [[nodiscard]] std::vector<duint> selectedRows() const;
    [[nodiscard]] duint primaryRowAddress(duint & rowOut) const;

    DbgAdapter* mAdapter = nullptr;
    ReferenceSearchKind mKind;
    Table* mMainTable = nullptr;
    Table* mSearchTable = nullptr;
    SearchList* mRefSearchList = nullptr;
    QLineEdit* mSearchBox = nullptr;
    QCheckBox* mRegexBox = nullptr;

    QProgressBar* mProgress = nullptr;
    QPushButton* mCancelButton = nullptr;
    QLabel* mCountLabel = nullptr;
    QTimer* mDrainTimer = nullptr;
    bool mFilterNeedsFullRefresh = false;

    QAction* mFollowDisasmAction = nullptr;
    QAction* mFollowDisasmAndDumpAction = nullptr;
    QAction* mFollowTargetDumpAction = nullptr;
    QAction* mFollowDestAction = nullptr;
    QAction* mFollowAddrDumpAction = nullptr;
    QAction* mToggleBpAction = nullptr;
    QAction* mSetBpAllAction = nullptr;
    QAction* mRemoveBpAllAction = nullptr;
    QAction* mCopyAddressAction = nullptr;
    QAction* mCopyInfoAction = nullptr;
    QAction* mCopyLineAction = nullptr;

    QThread* mWorker = nullptr;
    std::shared_ptr<std::atomic<bool>> mCancelled;
    std::shared_ptr<PendingState> mPending;
    bool mScanning = false;
};

class ReferenceManager : public QTabWidget
{
    Q_OBJECT

public:
    ReferenceManager(Architecture* architecture, DbgAdapter* adapter, QWidget* parent = nullptr);
    ~ReferenceManager() override;

    bool startSearch(ReferenceSearchKind kind, ReferenceSearchScope scope,
                     duint anchorAddress, duint anchorSize = 0);
    bool waitForRetiringWorkers(unsigned long timeoutMs);

    [[nodiscard]] ReferenceView* currentReferenceView() const;

signals:
    void followDisasmRequested(duint address);
    void followDumpRequested(duint address);
    void logMessage(const QString & msg);
    void showCpuRequested();

public slots:
    void onSessionEnded();
    void onBreakpointsChanged();
    void onSymbolsUpdated();

private slots:
    void closeTab(int index);
    void closeAllTabs();

private:
    void clearTabs();
    void retireView(ReferenceView* view);
    void retireWorker(QThread* worker);

    Architecture* mArchitecture = nullptr;
    DbgAdapter* mAdapter = nullptr;
    QPushButton* mCloseAllTabs = nullptr;
    QList<QPointer<ReferenceView>> mRetiringViews;
    QList<QPointer<QThread>> mRetiringWorkers;
};
