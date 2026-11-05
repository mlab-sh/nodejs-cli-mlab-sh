// dist/cjs holds CommonJS files under a "type": "module" package: mark the folder.
import { writeFileSync } from 'node:fs';
writeFileSync('dist/cjs/package.json', '{ "type": "commonjs" }\n');
