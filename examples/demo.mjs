import { fixture } from '../test/fixture.mjs';
import { main } from '../scan.mjs';

const cleanups = [];
const local = await fixture({ after: fn => cleanups.push(fn) });
try {
  await main(['example.com', '--format', 'text'], { scanOptions: local, write: text => process.stdout.write(text) });
} finally {
  await Promise.all(cleanups.map(fn => fn()));
}
