# Vendored third-party scripts

Served from our own origin so the Content-Security-Policy can stay
`script-src 'self'` (see `public/_headers`). Do not load scripts from CDNs.

| Library | Version | Source | npm integrity |
|---|---|---|---|
| Chart.js | 4.4.1 | `npm pack chart.js@4.4.1` → `dist/chart.umd.js` | `sha512-C74QN1bxwV1v2PEujhmKjOZ7iUM4w6BWs23Md/6aOZZSlwMzeCIDGuZay++rBgChYru7/+QFeoQW0fQoP534Dg==` |

To upgrade: `npm pack chart.js@<version>`, verify the integrity against
`npm view chart.js@<version> dist.integrity`, copy `dist/chart.umd.js` here,
and update this table.
