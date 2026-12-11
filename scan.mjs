import { writeFile } from 'node:fs/promises';
import { pathToFileURL } from 'node:url';
import { scan } from './scanner.mjs';

// The command handler accepts explicit transports and a writer for offline tests.
export async function main(args, { scanOptions = {}, write } = {}) {
  if (args.length !== 3 || !['--out', '--format'].includes(args[1]) || !args[0] || args[0].startsWith('-') ||
      !args[2] || (args[1] === '--format' && !['json', 'text'].includes(args[2]))) {
    throw new Error('Usage: node scan.mjs <domain> --format <json or text>, or --out <new-file.json>');
  }
  const output = await scan(args[0], scanOptions);
  if (args[1] === '--out') {
    await writeFile(args[2], JSON.stringify(output, null, 2) + '\n', { encoding: 'utf8', flag: 'wx' });
  } else if (write) {
    const text = args[2] === 'json' ? JSON.stringify(output, null, 2) + '\n' :
      `${output.domain}: ${output.counts.pass} pass, ${output.counts.warn} warn, ${output.counts.fail} fail\n` +
      output.checks.map(c => `${c.status.toUpperCase()} ${c.id}: ${c.explanation}`).join('\n') + '\n';
    write(text);
  }
  return output;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    const output = await main(process.argv.slice(2), { write: value => process.stdout.write(value) });
    process.exitCode = output.counts.fail ? 1 : 0;
  } catch {
    console.error('Scan error: check the domain and Usage: node scan.mjs <domain> --format <json or text>.');
    process.exitCode = 2;
  }
}
