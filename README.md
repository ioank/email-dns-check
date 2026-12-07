# email-dns-check

A small command-line tool that looks up a domain's email records and tells you, in plain words, what looks wrong.

It checks:

- **MX**: can the domain receive email at all?
- **SPF**: is there exactly one record, does it end in `~all` or `-all`, and is it near the 10-lookup limit?
- **DMARC**: is there a policy, is it `none`, `quarantine` or `reject`, and are reports switched on?
- **DKIM**: is there a key on the selectors most providers use?

It only reads public DNS. It sends no email and stores nothing.

## Use it

Needs Node.js 18 or newer. No dependencies.

```
git clone https://github.com/ioank/email-dns-check
cd email-dns-check
node src/cli.js example.com
```

You can also pass an email address (`node src/cli.js you@example.com`) and it will use the domain part.

Example output:

```
example.com

  PASS MX     mx1.example.com, mx2.example.com
  PASS SPF    Found, ends with "~all".
  WARN DMARC  Policy is none: monitoring only, fakes still get through.
  WARN DMARC  No rua= address, so you get no reports about who sends as you.
  PASS DKIM   Key found for selector selector1.
```

The exit code is `2` if anything failed, so it can sit in a script or a scheduled job.

## What it does not do

- It does not follow SPF `include:` records, so the lookup count is the top level only.
- DKIM keys under a custom selector name will not be found.
- No scoring and no advice on how to fix things.

For a scored check with fixes, use the free [email health check](https://ioank.com/email-check) on our site.

## Tests

```
npm test
```

## Licence

MIT. Made by [IOANK](https://ioank.com).
