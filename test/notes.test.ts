import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, test } from 'vitest';
import { SqliteNoteStore } from '../src/notes/sqlite-store.ts';
import { InvalidNoteError, MAX_BODY, MAX_TITLE, NotFoundError, type Owner } from '../src/notes/store.ts';

const ana: Owner = { issuer: 'https://login.example/one', subject: 'ana' };
const ben: Owner = { issuer: 'https://login.example/one', subject: 'ben' };
// Same subject as Ana, but from another login server: a different person.
const otherAna: Owner = { issuer: 'https://login.example/two', subject: 'ana' };

let store: SqliteNoteStore;
beforeEach(() => { store = new SqliteNoteStore(':memory:'); });
afterEach(() => store.close());

const titles = (notes: { title: string }[]) => notes.map((n) => n.title);

describe('creating and reading', () => {
  test('a new note can be read back', () => {
    const note = store.create(ana, { title: ' Shopping ', body: 'Milk\n' });
    expect(note).toMatchObject({ title: 'Shopping', body: 'Milk\n', version: 1, earlierVersions: [] });
    expect(store.read(ana, note.id)).toEqual(note);
  });

  test('the list shows the latest change first and no bodies', () => {
    const first = store.create(ana, { title: 'First', body: 'a' });
    store.create(ana, { title: 'Second', body: 'b' });
    expect(titles(store.list(ana))).toEqual(['Second', 'First']);
    expect(store.list(ana)[0]).not.toHaveProperty('body');
    expect(store.list(ana).find((n) => n.id === first.id)?.createdAt).toBe(first.createdAt);
  });

  test.each([
    ['no title', { title: '  ', body: '' }],
    ['a long title', { title: 'x'.repeat(MAX_TITLE + 1), body: '' }],
    ['a long body', { title: 'x', body: 'x'.repeat(MAX_BODY + 1) }],
  ])('%s is refused', (_, content) => {
    expect(() => store.create(ana, content)).toThrow(InvalidNoteError);
    expect(store.list(ana)).toEqual([]);
  });
});

describe('searching', () => {
  beforeEach(() => {
    store.create(ana, { title: 'Café list', body: 'Espresso' });
    store.create(ana, { title: 'Sale', body: '100% off, code A_B' });
  });

  test.each([
    ['CAFE', ['Café list']],
    ['espresso', ['Café list']],
    ['100%', ['Sale']],
    ['a_b', ['Sale']],
    ['%', ['Sale']],
    ["' OR 1=1 --", []],
  ])('%s', (text, expected) => {
    expect(titles(store.search(ana, text))).toEqual(expected);
  });

  test('an empty search is refused', () => {
    expect(() => store.search(ana, ' ')).toThrow(InvalidNoteError);
  });
});

describe('changing and restoring', () => {
  test('an update keeps the old version', () => {
    const { id } = store.create(ana, { title: 'Plan', body: 'one' });
    const updated = store.update(ana, id, { body: 'two' });
    expect(updated).toMatchObject({ title: 'Plan', body: 'two', version: 2 });
    expect(updated.earlierVersions).toMatchObject([{ version: 1, title: 'Plan' }]);
  });

  test('restoring brings back the text, and can itself be undone', () => {
    const { id } = store.create(ana, { title: 'Plan', body: 'one' });
    store.update(ana, id, { title: 'Ruined', body: '' });
    expect(store.restore(ana, id, 1)).toMatchObject({ title: 'Plan', body: 'one', version: 3 });
    expect(store.restore(ana, id, 2)).toMatchObject({ title: 'Ruined', body: '', version: 4 });
    expect(store.read(ana, id).earlierVersions.map((v) => v.version)).toEqual([3, 2, 1]);
  });

  test('restoring uses the versions of that note only', () => {
    const others = store.create(ben, { title: 'Ben', body: 'private to Ben' });
    store.update(ben, others.id, { body: 'changed' });
    const { id } = store.create(ana, { title: 'Plan', body: 'one' });
    expect(() => store.restore(ana, id, 1)).toThrow(NotFoundError);
    store.update(ana, id, { body: 'two' });
    expect(store.restore(ana, id, 1).body).toBe('one');
  });

  test('an update that changes nothing adds no version', () => {
    const note = store.create(ana, { title: 'Plan', body: 'one' });
    expect(store.update(ana, note.id, { title: 'Plan' })).toEqual(note);
  });

  test('a refused update changes nothing, and the store still works', () => {
    const note = store.create(ana, { title: 'Plan', body: 'one' });
    expect(() => store.update(ana, note.id, { title: '' })).toThrow(InvalidNoteError);
    expect(() => store.restore(ana, note.id, 1)).toThrow(NotFoundError);
    expect(store.read(ana, note.id)).toEqual(note);
    expect(store.update(ana, note.id, { body: 'two' }).version).toBe(2);
  });
});

describe('deleting', () => {
  test('a deleted note is gone', () => {
    const { id } = store.create(ana, { title: 'Plan', body: 'one' });
    store.delete(ana, id);
    expect(() => store.read(ana, id)).toThrow(NotFoundError);
    expect(() => store.restore(ana, id, 1)).toThrow(NotFoundError);
    expect(() => store.delete(ana, id)).toThrow(NotFoundError);
  });

  test('deleted text, also in old versions, is no longer in the file', () => {
    const folder = mkdtempSync(join(tmpdir(), 'notes-'));
    const file = join(folder, 'notes.sqlite');
    const onDisk = new SqliteNoteStore(file);
    try {
      const { id } = onDisk.create(ana, { title: 'Secret', body: 'first-secret-text' });
      onDisk.update(ana, id, { body: 'second-secret-text' });
      expect(readFileSync(file, 'latin1')).toContain('first-secret-text');
      onDisk.delete(ana, id);
      expect(readFileSync(file, 'latin1')).not.toMatch(/(first|second)-secret-text/);
    } finally {
      onDisk.close();
      rmSync(folder, { recursive: true });
    }
  });

  test('notes are still there after closing and opening the file', () => {
    const folder = mkdtempSync(join(tmpdir(), 'notes-'));
    const file = join(folder, 'notes.sqlite');
    try {
      const before = new SqliteNoteStore(file);
      const note = before.create(ana, { title: 'Plan', body: 'one' });
      before.close();
      const after = new SqliteNoteStore(file);
      const found = after.read(ana, note.id);
      after.close();
      expect(found).toEqual(note);
    } finally {
      rmSync(folder, { recursive: true });
    }
  });
});

describe.each([['another user', ben], ['the same subject from another issuer', otherAna]])('%s', (_, stranger) => {
  test('cannot see, change or delete a note, and gets the same answer as for no note', () => {
    const { id } = store.create(ana, { title: 'Private', body: 'one' });
    const note = store.update(ana, id, { body: 'two' });

    const attempts = [
      (which: string) => store.read(stranger, which),
      (which: string) => store.update(stranger, which, { body: 'hacked' }),
      (which: string) => store.restore(stranger, which, 1),
      (which: string) => store.delete(stranger, which),
    ];
    const answer = (attempt: (which: string) => unknown, which: string) => {
      try { return attempt(which); } catch (error) { return error; }
    };
    for (const attempt of attempts) {
      const real = answer(attempt, id);
      expect(real).toBeInstanceOf(NotFoundError);
      expect(real).toEqual(answer(attempt, 'does-not-exist'));
    }
    expect(store.list(stranger)).toEqual([]);
    expect(store.search(stranger, 'private')).toEqual([]); // in the title
    expect(store.search(stranger, 'two')).toEqual([]); // in the body
    expect(store.deleteAll(stranger)).toBe(0);
    expect(store.read(ana, id)).toEqual(note);
  });

  test('keeps their own notes when all of Ana\'s are deleted', () => {
    store.create(ana, { title: 'A1', body: '' });
    store.create(ana, { title: 'A2', body: '' });
    store.create(stranger, { title: 'Mine', body: '' });
    expect(store.deleteAll(ana)).toBe(2);
    expect(store.list(ana)).toEqual([]);
    expect(titles(store.list(stranger))).toEqual(['Mine']);
  });
});

test.each([{ issuer: '', subject: 'ana' }, { issuer: 'https://login.example/one', subject: '' }])(
  'an incomplete owner is refused everywhere: %o', (owner) => {
    expect(() => store.list(owner)).toThrow('owner');
    expect(() => store.create(owner, { title: 'x', body: '' })).toThrow('owner');
    expect(() => store.deleteAll(owner)).toThrow('owner');
  });
