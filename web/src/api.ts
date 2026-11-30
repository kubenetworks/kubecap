export interface ExportFilter {
  namespace: string;
  session: string;
  generation?: number;
  from: string;
  to: string;
}

export async function exportPCAP(
  filter: ExportFilter,
  csrfToken: string,
  fetchImpl: typeof globalThis.fetch = globalThis.fetch,
): Promise<Blob> {
  const query = new URLSearchParams({
    namespace: filter.namespace,
    session: filter.session,
    from: filter.from,
    to: filter.to,
  });
  if (filter.generation !== undefined) {
    query.set('generation', String(filter.generation));
  }
  const response = await fetchImpl(`/api/v1/export.pcap?${query}`, {
    method: 'GET',
    credentials: 'same-origin',
    referrerPolicy: 'same-origin',
    headers: { 'X-CSRF-Token': csrfToken },
  });
  if (!response.ok) {
    throw new Error(`export failed with status ${response.status}`);
  }
  return response.blob();
}
