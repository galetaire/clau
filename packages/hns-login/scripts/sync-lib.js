'use strict';

// The verifier lives in Clau (docker/web/lib), which runs it too. Copy it into
// this package before testing or packing, so both always use the same code.
const fs = require('fs');
const path = require('path');

const from = path.join(__dirname, '..', '..', '..', 'docker', 'web', 'lib');
const to = path.join(__dirname, '..', 'lib');
fs.mkdirSync(to, {recursive: true});
for (const file of ['auth.js', 'dns.js']) {
  fs.copyFileSync(path.join(from, file), path.join(to, file));
}
console.log(`Copied auth.js and dns.js from ${path.relative(process.cwd(), from)}`);
