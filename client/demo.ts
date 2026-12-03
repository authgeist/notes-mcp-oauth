import { Client, StreamableHTTPClientTransport } from '@modelcontextprotocol/client';
import type { Login } from './login.ts';

export async function connect(login: Login): Promise<Client> {
  return login.run(async () => {
    const client = new Client({ name: 'notes-demo-client', version: '0.0.0' }, { versionNegotiation: { mode: { pin: '2026-07-28' } } });
    await client.connect(new StreamableHTTPClientTransport(new URL(login.server), { authProvider: login, fetch: login.fetch }));
    return client;
  });
}

// Uses a tool, logging in again if the server asks for it.
export async function useTool(client: Client, login: Login, name: string, args: Record<string, unknown> = {}) {
  const result = await login.run(() => client.callTool({ name, arguments: args }));
  if (result.isError) throw new Error(`${name} failed: ${JSON.stringify(result.content)}`);
  return result.structuredContent as Record<string, any>;
}

// Each part needs one more permission than the one before. It deletes only the
// note it made itself.
export async function demo(login: Login, log: (text: string) => void): Promise<void> {
  log('\n1. Connect, knowing only the address of the server');
  const client = await connect(login);
  const { tools } = await client.listTools();
  log(`Result: connected, the server has ${tools.length} tools`);

  log('\n2. List the notes');
  const { notes } = await useTool(client, login, 'list_notes');
  log(`Result: ${notes.length} note(s)`);

  log('\n3. Create a note');
  const { created } = await useTool(client, login, 'create_note', { title: 'From the demo client', body: 'This note is deleted at the end.' });
  log('Result: created');

  log('\n4. Read it');
  const { note } = await useTool(client, login, 'read_note', { id: created.id });
  log(`Result: ${JSON.stringify(note.body)}`);

  log('\n5. Delete it, which needs a one-time code');
  const { deleted } = await useTool(client, login, 'delete_note', { id: created.id });
  log(`Result: ${deleted} note deleted`);
  await client.close();
}
