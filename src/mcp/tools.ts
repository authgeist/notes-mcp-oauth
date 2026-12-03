// Every tool, with the permission it needs. This table is the only place where
// tools are defined, so it can be read as a security policy.
import { z } from 'zod';
import type { SCOPES } from '../config.ts';
import { MAX_BODY, MAX_TITLE, type NoteStore, type Owner } from '../notes/store.ts';

export interface Tool {
  name: string;
  scope: (typeof SCOPES)[number];
  readOnly: boolean;
  description: string;
  input: z.ZodObject;
  // Returns what the client gets. Can only reach the notes of `owner`.
  run: (store: NoteStore, owner: Owner, input: never) => Record<string, unknown>;
}

// These cannot be undone, so they also need a new login with a one-time code.
export const isDestructive = ({ scope }: Tool) => scope === 'notes:delete';

// Lets TypeScript work out the type of `input` in `run` from the schema.
const tool = <Input extends z.ZodObject>(
  definition: Omit<Tool, 'input' | 'run'> & {
    input: Input;
    run: (store: NoteStore, owner: Owner, input: z.infer<Input>) => Record<string, unknown>;
  },
): Tool => definition;

const id = z.string().max(100).describe('The ID of the note, from list_notes or search_notes');
const title = z.string().max(MAX_TITLE);
const body = z.string().max(MAX_BODY);

export const TOOLS: readonly Tool[] = [
  tool({
    name: 'list_notes',
    scope: 'notes:read',
    readOnly: true,
    description: 'List the titles and dates of all notes, latest change first.',
    input: z.strictObject({}),
    run: (store, owner) => ({ notes: store.list(owner) }),
  }),
  tool({
    name: 'search_notes',
    scope: 'notes:read',
    readOnly: true,
    description: 'Find notes whose title or text contains some words. Ignores capitals and accents.',
    input: z.strictObject({ text: z.string().min(1).max(MAX_TITLE) }),
    run: (store, owner, { text }) => ({ notes: store.search(owner, text) }),
  }),
  tool({
    name: 'read_note',
    scope: 'notes:read',
    readOnly: true,
    description: 'Read one note, and see which earlier versions it has.',
    input: z.strictObject({ id }),
    run: (store, owner, input) => ({ note: store.read(owner, input.id) }),
  }),
  tool({
    name: 'create_note',
    scope: 'notes:write',
    readOnly: false,
    description: 'Add a note.',
    input: z.strictObject({ title, body }),
    run: (store, owner, content) => ({ created: summary(store.create(owner, content)) }),
  }),
  tool({
    name: 'update_note',
    scope: 'notes:write',
    readOnly: false,
    description: 'Change the title or the text of a note. The old version is kept and can be restored.',
    input: z.strictObject({ id, title: title.optional(), body: body.optional() }),
    run: (store, owner, { id: which, ...change }) => ({ updated: summary(store.update(owner, which, change)) }),
  }),
  tool({
    name: 'restore_note_version',
    scope: 'notes:write',
    readOnly: false,
    description: 'Bring back an earlier version of a note. The current one is kept too, so this can be undone.',
    input: z.strictObject({ id, version: z.int().positive() }),
    run: (store, owner, input) => ({ restored: summary(store.restore(owner, input.id, input.version)) }),
  }),
  tool({
    name: 'delete_note',
    scope: 'notes:delete',
    readOnly: false,
    description: 'Permanently delete a note and its earlier versions. This cannot be undone.',
    input: z.strictObject({ id }),
    run: (store, owner, input) => {
      store.delete(owner, input.id);
      return { deleted: 1 };
    },
  }),
  tool({
    name: 'delete_all_notes',
    scope: 'notes:delete',
    readOnly: false,
    description: 'Permanently delete all of the user\'s notes and their earlier versions. This cannot be undone.',
    input: z.strictObject({}),
    run: (store, owner) => ({ deleted: store.deleteAll(owner) }),
  }),
];

// The writing tools do not return text, so notes:write alone cannot read notes.
function summary({ id: noteId, version }: { id: string; version: number }) {
  return { id: noteId, version };
}
