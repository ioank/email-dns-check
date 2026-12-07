import { promises as dns } from 'node:dns';
import { spfFindings, dmarcFindings } from './parse.js';

// Selectors used by common providers. A custom selector will not be found.
export const SELECTORS = ['default', 'selector1', 'selector2', 'google', 'k1', 'k2', 's1', 's2', 'mail', 'dkim', 'resend', 'mandrill'];

const txt = async (name) => {
  try {
    return (await dns.resolveTxt(name)).map((parts) => parts.join(''));
  } catch (e) {
    if (['ENOTFOUND', 'ENODATA'].includes(e.code)) return [];
    throw e;
  }
};

export function cleanDomain(input) {
  return String(input).trim().toLowerCase()
    .replace(/^.*@/, '').replace(/^https?:\/\//, '').replace(/[/?#].*$/, '').replace(/\.$/, '');
}

export async function check(input) {
  const domain = cleanDomain(input);
  const findings = [];

  // Make sure the domain exists before reading "no record" as a real answer.
  try {
    await dns.resolveNs(domain);
  } catch (e) {
    if (['ENOTFOUND', 'ENODATA'].includes(e.code)) throw new Error(`${domain} was not found in DNS. Check the spelling, or your network's DNS.`);
    throw e;
  }

  let mx = [];
  try { mx = await dns.resolveMx(domain); } catch (e) { if (!['ENOTFOUND', 'ENODATA'].includes(e.code)) throw e; }
  findings.push(mx.length
    ? ['pass', 'MX', mx.sort((a, b) => a.priority - b.priority).map((m) => m.exchange).join(', ')]
    : ['warn', 'MX', 'No MX records. This domain cannot receive email.']);

  findings.push(...spfFindings(await txt(domain)));
  findings.push(...dmarcFindings(await txt(`_dmarc.${domain}`)));

  const found = [];
  await Promise.all(SELECTORS.map(async (s) => {
    const r = await txt(`${s}._domainkey.${domain}`);
    if (r.some((v) => /v=DKIM1|k=rsa|p=/i.test(v))) found.push(s);
  }));
  findings.push(found.length
    ? ['pass', 'DKIM', `Key found for selector ${found.sort().join(', ')}.`]
    : ['warn', 'DKIM', 'No key on the common selectors. You may use a custom one; check with your provider.']);

  return { domain, findings };
}
