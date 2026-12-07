// Pure helpers: no network, easy to test.

// SPF mechanisms that cost a DNS lookup (RFC 7208, section 4.6.4).
const LOOKUP = /^[+\-~?]?(include:|a\b|a:|a\/|mx\b|mx:|mx\/|ptr\b|ptr:|exists:)|^redirect=/i;

export function parseSpf(record) {
  const terms = record.trim().split(/\s+/).slice(1);
  const all = terms.find((t) => /^[+\-~?]?all$/i.test(t)) || null;
  const lookups = terms.filter((t) => LOOKUP.test(t)).length;
  const includes = terms
    .filter((t) => /^[+\-~?]?include:/i.test(t))
    .map((t) => t.split(':')[1]);
  return { terms, all, lookups, includes };
}

export function parseTags(record) {
  const tags = {};
  for (const part of record.split(';')) {
    const i = part.indexOf('=');
    if (i < 1) continue;
    tags[part.slice(0, i).trim().toLowerCase()] = part.slice(i + 1).trim();
  }
  return tags;
}

export function spfFindings(records) {
  const spf = records.filter((r) => /^v=spf1(\s|$)/i.test(r));
  if (spf.length === 0) return [['fail', 'SPF', 'No SPF record. Anyone can claim to send email as this domain.']];
  if (spf.length > 1) return [['fail', 'SPF', `${spf.length} SPF records found. There must be exactly one, or SPF fails.`]];
  const { all, lookups } = parseSpf(spf[0]);
  const out = [];
  if (!all) out.push(['warn', 'SPF', 'No "all" at the end, so mail from unlisted servers is not flagged.']);
  else if (/^\+?all$/i.test(all)) out.push(['fail', 'SPF', '"+all" lets any server send as you. Use "~all" or "-all".']);
  else if (/^\?all$/i.test(all)) out.push(['warn', 'SPF', '"?all" is neutral and gives receivers no guidance.']);
  else out.push(['pass', 'SPF', `Found, ends with "${all}".`]);
  if (lookups > 10) out.push(['fail', 'SPF', `${lookups} DNS lookups at the top level. The limit is 10, so SPF will fail.`]);
  else if (lookups >= 8) out.push(['warn', 'SPF', `${lookups} DNS lookups at the top level, close to the limit of 10 (includes add more).`]);
  return out;
}

export function dmarcFindings(records) {
  const dmarc = records.filter((r) => /^v=DMARC1(\s|;|$)/i.test(r));
  if (dmarc.length === 0) return [['fail', 'DMARC', 'No DMARC record at _dmarc. Receivers have no instruction for fakes.']];
  if (dmarc.length > 1) return [['fail', 'DMARC', 'More than one DMARC record. Receivers will ignore them all.']];
  const t = parseTags(dmarc[0]);
  const out = [];
  const p = (t.p || '').toLowerCase();
  if (p === 'reject') out.push(['pass', 'DMARC', 'Policy is reject. Fakes are refused.']);
  else if (p === 'quarantine') out.push(['pass', 'DMARC', 'Policy is quarantine. Fakes go to spam.']);
  else if (p === 'none') out.push(['warn', 'DMARC', 'Policy is none: monitoring only, fakes still get through.']);
  else out.push(['fail', 'DMARC', 'Record has no valid p= policy.']);
  if (t.pct && Number(t.pct) < 100) out.push(['warn', 'DMARC', `pct=${t.pct}, so the policy only applies to part of your mail.`]);
  if (!t.rua) out.push(['warn', 'DMARC', 'No rua= address, so you get no reports about who sends as you.']);
  return out;
}
