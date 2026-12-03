// What the rest of the server may do with notes. Nothing here knows about
// tokens or HTTP, and every call says whose notes it is about.

// A subject is only unique within its issuer, so both identify a user.
export interface Owner {
  issuer: string;
  subject: string;
}

export interface NoteSummary {
  id: string;
  title: string;
  createdAt: string;
  updatedAt: string;
}

export interface Note extends NoteSummary {
  body: string;
  version: number;
  // Newest first. These can be restored.
  earlierVersions: { version: number; title: string; savedAt: string }[];
}

export interface NoteStore {
  // Newest change first.
  list(owner: Owner): NoteSummary[];
  // Looks in titles and bodies, ignoring capitals and accents.
  search(owner: Owner, text: string): NoteSummary[];
  read(owner: Owner, id: string): Note;
  create(owner: Owner, content: { title: string; body: string }): Note;
  // Keeps the old version. What is left out stays as it is.
  update(owner: Owner, id: string, change: { title?: string | undefined; body?: string | undefined }): Note;
  // Saves the current text as a version too, so restoring can be undone.
  restore(owner: Owner, id: string, version: number): Note;
  // Permanent, versions included.
  delete(owner: Owner, id: string): void;
  deleteAll(owner: Owner): number;
  close(): void;
}

export const MAX_TITLE = 200;
export const MAX_BODY = 100_000;

// Also used for another user's note. The answer must not reveal that it exists.
export class NotFoundError extends Error {
  override name = 'NotFoundError';
}

export class InvalidNoteError extends Error {
  override name = 'InvalidNoteError';
}
