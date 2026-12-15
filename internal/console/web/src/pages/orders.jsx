import { ChevronRight, ListChecks } from "lucide-react";
import { useState } from "react";
import { ErrorPanel } from "@/components/flows/error-panel";
import { Pagination, useCursorPager } from "@/components/flows/pagination";
import { RefreshControl } from "@/components/flows/refresh-control";
import { Badge } from "@/components/ui/badge";
import { Card } from "@/components/ui/card";
import { EmptyState } from "@/components/ui/empty-state";
import { SearchInput } from "@/components/ui/input";
import { PageHeader } from "@/components/ui/page-header";
import { Skeleton } from "@/components/ui/skeleton";
import { formatDateTime } from "@/lib/format";
import { useApi } from "@/lib/hooks";
import { orderStage } from "@/lib/orders";
import { useWorkspace } from "@/lib/workspace";
import { hrefFor } from "@/routes";
import { OrderDetail } from "./order-detail";

export function OrdersPage({ orderID }) {
  const { autoRefresh, refreshNonce } = useWorkspace();
  const pager = useCursorPager("orders");
  const { data, error, loading, updatedAt, refresh } = useApi(orderID ? `/orders/${encodeURIComponent(orderID)}` : "/orders", {
    params: orderID ? {} : { limit: 25, cursor: pager.cursor },
    // A detail refresh verifies the full evidence bundle. Keep that explicit.
    pollMs: !orderID && autoRefresh ? 30000 : 0,
    deps: [refreshNonce],
  });
  return (
    <div className="mx-auto w-full max-w-[1600px] px-4 py-5 wrap-anywhere sm:px-6 lg:px-8">
      <PageHeader
        eyebrow={orderID ? "Work order" : "Factory"}
        title={orderID || "Work orders"}
        backHref={orderID ? hrefFor("orders") : undefined}
        backLabel="All work orders"
        description={orderID
          ? "Review the evidence here. Only the designated reviewer can decide through the project gateway."
          : "Open an order to trace requirements, review changes and inspect proof. Details require project access."}
        actions={<RefreshControl updatedAt={updatedAt} loading={loading} onRefresh={refresh} />}
      />
      {loading ? (
        <div role="status" aria-label="Loading work orders"><Skeleton className="h-52" /></div>
      ) : orderID ? (
        <OrderDetail key={data?.subject} orderID={orderID} data={data} error={error} onRetry={refresh} />
      ) : (
        <OrderList data={data?.orders} page={data?.page} pager={pager} error={error} onRetry={refresh} />
      )}
    </div>
  );
}

export function OrderList({ data, page, pager, error, onRetry }) {
  const [query, setQuery] = useState("");
  if (error?.status === 404) {
    return <EmptyState icon={<ListChecks />} title="Work orders are disabled" description="This console has no work order reader configured." />;
  }
  if (error?.status === 403) {
    return <ErrorPanel title="Authenticated access required" error={{ status: 403, message: "Open the console through the secure project gateway." }} onRetry={onRetry} />;
  }
  if (error || !Array.isArray(data)) {
    return <ErrorPanel title="Work orders unavailable" error={{ status: error?.status, message: "The order index could not be read." }} onRetry={onRetry} />;
  }
  if (!data.length && !pager?.canPrev) return <EmptyState icon={<ListChecks />} title="No work orders yet" />;

  const filter = query.trim().toLowerCase();
  const orders = filter ? data.filter(({ id, stage }) => `${id} ${orderStage(stage)}`.toLowerCase().includes(filter)) : data;
  return (
    <Card>
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border p-3">
        <SearchInput className="w-full sm:w-72" placeholder="Filter this page by ID or stage…" value={query} onChange={(event) => setQuery(event.target.value)} />
        <span className="tabular text-xs text-muted-foreground" aria-live="polite">{orders.length} of {data.length} orders</span>
      </div>
      <ul className="divide-y divide-border">
        {orders.map(({ id, stage, version, revision, generation, updated }) => (
          <li key={id}>
            <a href={hrefFor("order", id)} className="group flex items-center gap-3 px-4 py-3 hover:bg-muted/60">
              <div className="grid min-w-0 flex-1 items-center gap-2 text-xs text-muted-foreground sm:grid-cols-2 xl:grid-cols-4">
                <span className="mono text-[13px] font-semibold text-foreground group-hover:text-primary">{id}</span>
                <span className="flex flex-wrap items-center gap-1.5">
                  <Badge variant="info" dot>{orderStage(stage)}</Badge>
                  {version === "v2" ? <Badge variant="primary">V2</Badge> : null}
                </span>
                <span>Revision {revision} · Generation {generation}</span>
                <span>Updated {formatDateTime(updated)}</span>
              </div>
              <ChevronRight className="h-4 w-4 shrink-0 text-muted-foreground group-hover:text-primary" aria-hidden="true" />
            </a>
          </li>
        ))}
      </ul>
      {!orders.length ? <EmptyState compact title="No matching work orders" /> : null}
      {page?.next_cursor || pager?.canPrev ? (
        <Pagination page={page} itemCount={data.length} noun="orders"
          pageIndex={pager.pageIndex} pageCount={Math.ceil(page.total / page.limit)}
          onPrev={pager.goPrev} onNext={() => pager.goNext(page.next_cursor)}
          prevDisabled={!pager.canPrev} nextDisabled={!page.next_cursor} />
      ) : null}
    </Card>
  );
}
