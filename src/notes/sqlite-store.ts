import { randomUUID } from 'node:crypto';
import { DatabaseSync, type SQLInputValue } from 'node:sqlite';
import {
  InvalidNoteError, MAX_BODY, MAX_TITLE, NotFoundError,
  type Note, type NoteStore, type NoteSummary, type Owner,
} from './store.ts';

const SCHEMA = `
  CREATE TABLE IF NOT EXISTS notes (
    id         TEXT PRIMARY KEY,
    issuer     TEXT NOT NULL CHECK (issuer <> ''),
    subject    TEXT NOT NULL CHECK (subject <> ''),
    title      TEXT NOT NULL,
    body       TEXT NOT NULL,
    version    INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
  ) STRICT;
  CREATE INDEX IF NOT EXISTS notes_by_owner ON notes (issuer, subject, updated_at);
  CREATE TABLE IF NOT EXISTS earlier_versions (
    note_id  TEXT NOT NULL REFERENCES notes (id) ON DELETE CASCADE,
    version  INTEGER NOT NULL,
    title    TEXT NOT NULL,
    body     TEXT NOT NULL,
    saved_at TEXT NOT NULL,
    PRIMARY KEY (note_id, version)
  ) STRICT;
`;

const SUMMARY = 'id, title, created_at AS createdAt, updated_at AS updatedAt';
// Every statement on notes contains this. There is no way to read one without an owner.
const OWNED = 'issuer = :issuer AND subject = :subject';
const NEWEST_FIRST = 'ORDER BY updated_at DESC, rowid DESC';

type NoteRow = Omit<Note, 'earlierVersions'>;

export class SqliteNoteStore implements NoteStore {
  readonly #db: DatabaseSync;

  // `path` is a file, or ':memory:' for a database that disappears when closed.
  constructor(path: string) {
    this.#db = new DatabaseSync(path, { enableForeignKeyConstraints: true });
    // "Permanently delete" should mean it: overwrite deleted text in the file.
    this.#db.exec('PRAGMA secure_delete = ON');
    this.#db.function('fold', { deterministic: true }, (text) => fold(String(text)));
    this.#db.exec(SCHEMA);
  }

  list(owner: Owner): NoteSummary[] {
    return this.#all<NoteSummary>(`SELECT ${SUMMARY} FROM notes WHERE ${OWNED} ${NEWEST_FIRST}`, by(owner));
  }

  search(owner: Owner, text: string): NoteSummary[] {
    const wanted = fold(text.trim());
    if (!wanted) throw new InvalidNoteError('Say what to search for');
    // instr() takes the text literally, so % and _ have no special meaning.
    return this.#all<NoteSummary>(
      `SELECT ${SUMMARY} FROM notes
       WHERE ${OWNED} AND (instr(fold(title), :wanted) > 0 OR instr(fold(body), :wanted) > 0) ${NEWEST_FIRST}`,
      { ...by(owner), wanted },
    );
  }

  read(owner: Owner, id: string): Note {
    const [row] = this.#all<NoteRow>(
      `SELECT ${SUMMARY}, body, version FROM notes WHERE id = :id AND ${OWNED}`, { ...by(owner), id });
    if (!row) throw new NotFoundError('There is no note with that ID');
    const earlierVersions = this.#all<Note['earlierVersions'][number]>(
      `SELECT version, title, saved_at AS savedAt FROM earlier_versions
       WHERE note_id = :id ORDER BY version DESC`, { id });
    return { ...row, earlierVersions };
  }

  create(owner: Owner, content: { title: string; body: string }): Note {
    const id = randomUUID();
    const now = new Date().toISOString();
    this.#run(
      `INSERT INTO notes (id, issuer, subject, title, body, version, created_at, updated_at)
       VALUES (:id, :issuer, :subject, :title, :body, 1, :now, :now)`,
      { ...by(owner), id, now, ...valid(content) },
    );
    return this.read(owner, id);
  }

  update(owner: Owner, id: string, change: { title?: string | undefined; body?: string | undefined }): Note {
    return this.#transaction(() => {
      const current = this.read(owner, id);
      return this.#replace(owner, current, {
        title: change.title ?? current.title,
        body: change.body ?? current.body,
      });
    });
  }

  restore(owner: Owner, id: string, version: number): Note {
    return this.#transaction(() => {
      const current = this.read(owner, id); // checks the owner before looking at versions
      const [earlier] = this.#all<{ title: string; body: string }>(
        'SELECT title, body FROM earlier_versions WHERE note_id = :id AND version = :version', { id, version });
      if (!earlier) throw new NotFoundError('That note has no such earlier version');
      return this.#replace(owner, current, earlier);
    });
  }

  delete(owner: Owner, id: string): void {
    const deleted = this.#run(`DELETE FROM notes WHERE id = :id AND ${OWNED}`, { ...by(owner), id });
    if (deleted === 0) throw new NotFoundError('There is no note with that ID');
  }

  deleteAll(owner: Owner): number {
    return this.#run(`DELETE FROM notes WHERE ${OWNED}`, by(owner));
  }

  close(): void {
    this.#db.close();
  }

  #replace(owner: Owner, current: Note, content: { title: string; body: string }): Note {
    const next = valid(content);
    if (next.title === current.title && next.body === current.body) return current;
    const { id, version } = current;
    const now = new Date().toISOString();
    this.#run(
      `INSERT INTO earlier_versions (note_id, version, title, body, saved_at)
       SELECT id, version, title, body, updated_at FROM notes WHERE id = :id AND ${OWNED}`,
      { ...by(owner), id },
    );
    this.#run(
      `UPDATE notes SET title = :title, body = :body, version = :version, updated_at = :now
       WHERE id = :id AND ${OWNED}`,
      { ...by(owner), id, now, version: version + 1, ...next },
    );
    return this.read(owner, id);
  }

  #transaction<T>(work: () => T): T {
    this.#db.exec('BEGIN IMMEDIATE');
    try {
      const result = work();
      this.#db.exec('COMMIT');
      return result;
    } catch (error) {
      if (this.#db.isTransaction) this.#db.exec('ROLLBACK');
      throw error;
    }
  }

  #all<Row>(sql: string, values: Record<string, SQLInputValue>): Row[] {
    return this.#db.prepare(sql).all(values).map((row) => ({ ...row }) as Row);
  }

  #run(sql: string, values: Record<string, SQLInputValue>): number {
    return Number(this.#db.prepare(sql).run(values).changes);
  }
}

// A missing issuer or subject must never turn into "everyone" or a shared user.
function by({ issuer, subject }: Owner): { issuer: string; subject: string } {
  if (!issuer || !subject) throw new Error('An owner needs an issuer and a subject');
  return { issuer, subject };
}

function valid({ title, body }: { title: string; body: string }): { title: string; body: string } {
  const trimmed = title.trim();
  if (!trimmed) throw new InvalidNoteError('A note needs a title');
  if (trimmed.length > MAX_TITLE) throw new InvalidNoteError(`The title is longer than ${MAX_TITLE} characters`);
  if (body.length > MAX_BODY) throw new InvalidNoteError(`The note is longer than ${MAX_BODY} characters`);
  return { title: trimmed, body };
}

// "Café" and "CAFE" become the same text.
function fold(text: string): string {
  return text.normalize('NFD').replace(/\p{M}/gu, '').toLowerCase();
}
