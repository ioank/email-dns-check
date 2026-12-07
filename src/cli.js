#!/usr/bin/env node
import { check } from './check.js';

const input = process.argv[2];
if (!input) {
  console.log('Usage: email-dns-check <domain or email address>');
  process.exit(1);
}

const mark = { pass: 'PASS', warn: 'WARN', fail: 'FAIL' };
try {
  const { domain, findings } = await check(input);
  console.log(`\n${domain}\n`);
  for (const [level, area, text] of findings) console.log(`  ${mark[level].padEnd(5)}${area.padEnd(7)}${text}`);
  console.log('');
  process.exit(findings.some(([l]) => l === 'fail') ? 2 : 0);
} catch (e) {
  console.error(`Lookup failed: ${e.message}`);
  process.exit(1);
}
