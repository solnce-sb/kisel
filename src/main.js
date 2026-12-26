import { parse, HELP, VERSION } from './cli.js';
import { run } from './pipeline.js';
import { Summary } from './report.js';
import { ProtocolCounts } from './models.js';
import { killAllTunnels } from './tunnel.js';

let _signaled = false;
function onSignal() {
  if (_signaled) return;
  _signaled = true;
  try { killAllTunnels(); } catch {}
  process.exit(0);
}
process.on('SIGTERM', onSignal);
process.on('SIGINT', onSignal);

async function main() {
  let action;
  try { action = parse(process.argv.slice(2)); }
  catch (e) { console.error('Kisel:', e.message); return 2; }

  if (action.kind === 'help') { process.stdout.write(HELP); return 0; }
  if (action.kind === 'version') { console.log(`Kisel ${VERSION}`); return 0; }

  try {
    const report = await run(action.settings);
    if (report) {
      report.outcome.xrayCounts = ProtocolCounts.of(report.outcome.xrayNodes);
      console.log(new Summary(report).render());
    }
    return 0;
  } catch (e) {
    console.error('Kisel:', e.stack || e.message);
    return 1;
  }
}

process.exit(await main());
