// Pull the indicators out of a report and look up the IPs and hashes.
//   MLAB_API_KEY=... node examples/triage.mjs report.txt
import { readFile } from 'node:fs/promises';
import { MlabClient, QuotaError } from '@mlabsh/mlab-sh';

const mlab = new MlabClient();
const { iocs } = await mlab.extractIocs(await readFile(process.argv[2] ?? 0, 'utf8'));

try {
  for (const { value } of iocs.ip ?? []) {
    const ip = await mlab.lookupIp(value);
    console.log(value, ip.country ?? '', ip.isp ?? '');
  }
  const hashes = (iocs.hash ?? []).map((h) => h.value);
  if (hashes.length) console.log(await mlab.lookupHashes(hashes));
} catch (e) {
  if (e instanceof QuotaError) console.error(`quota spent, retry in ${e.retryAfter}s`);
  else throw e;
}
console.log('quota left:', mlab.lastQuota);
