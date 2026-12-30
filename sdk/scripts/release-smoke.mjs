// Import-and-call smoke test for the installed @reede/client tarball.
// Run from a directory where @reede/client is installed. Usage: node release-smoke.mjs BASE_URL
import { ReedeClient } from '@reede/client';

const EXPECTED_TASK = '00000000-0000-0000-0000-00000000d1e5';
const client = new ReedeClient(process.argv[2], () => 'dry-run-token', { allowLocalHttp: true });
const tasks = await client.listTasks({ limit: 5 });
if (!Array.isArray(tasks) || tasks[0]?.task_id !== EXPECTED_TASK) {
  console.error('unexpected listTasks result:', JSON.stringify(tasks));
  process.exit(1);
}
console.log(`node smoke ok: @reede/client listTasks returned ${tasks.length} task(s)`);
