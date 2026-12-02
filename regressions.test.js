const { SlimCryptDB } = require('./SlimCryptDB');
const fs = require('fs').promises;
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const { spawnSync } = require('child_process');

describe('transaction, index and metadata regressions', () => {
  let directory, key, db;
  const open = async () => {
    db = new SlimCryptDB(directory, key);
    await db.ready();
    return db;
  };
  beforeEach(async () => {
    directory = await fs.mkdtemp(path.join(os.tmpdir(), 'slim-regressions-'));
    key = crypto.randomBytes(32);
    await open();
  });
  afterEach(async () => {
    await db.close().catch(() => {});
    await fs.rm(directory, { recursive: true, force: true });
  });

  test('indexed OR, compound equality, and partial compound predicates match scans after reopen', async () => {
    await db.createTable('facts');
    await db.addData('facts', { id: 'a', person: 'one', at: 1 });
    await db.addData('facts', { id: 'b', person: 'two', at: 2 });
    const queries = [
      {
        operator: 'or',
        conditions: [
          { column: 'person', operator: '==', value: 'one' },
          { column: 'at', operator: '==', value: 2 },
        ],
      },
      {
        operator: 'and',
        conditions: [
          { column: 'person', operator: '==', value: 'one' },
          { column: 'at', operator: '==', value: 1 },
        ],
      },
      {
        operator: 'and',
        conditions: [
          { column: 'person', operator: '==', value: 'one' },
          { column: 'at', operator: '>=', value: 1 },
        ],
      },
    ];
    const expected = await Promise.all(
      queries.map((filter) => db.queryData('facts', { filter }))
    );
    await db.createIndex('facts', 'compound', ['person', 'at']);
    for (let i = 0; i < queries.length; i++)
      expect(await db.queryData('facts', { filter: queries[i] })).toEqual(
        expected[i]
      );
    await db.close();
    await open();
    expect(db.indexes.has('compound')).toBe(true);
    for (let i = 0; i < queries.length; i++)
      expect(await db.queryData('facts', { filter: queries[i] })).toEqual(
        expected[i]
      );
  });

  test('later validation and storage failures restore all tables and indexes across reopen', async () => {
    await db.createTable('first');
    await db.createTable('second');
    await db.createIndex('first', 'unique', ['value'], { unique: true });
    await db.addData('second', { id: 'duplicate' });
    let tx = await db.startTransaction();
    await db.addData('first', { id: 'a', value: 'retry' }, tx);
    await db.addData('second', { id: 'duplicate' }, tx);
    await expect(db.commitTransaction(tx)).rejects.toThrow('Duplicate ID');
    tx = await db.startTransaction();
    await db.addData('first', { id: 'a', value: 'retry' }, tx);
    await db.addData('second', { id: 'b' }, tx);
    const atomic = db._atomicWrite.bind(db);
    let writes = 0;
    db._atomicWrite = async (...args) => {
      if (++writes === 2) throw new Error('injected later write failure');
      return atomic(...args);
    };
    await expect(db.commitTransaction(tx)).rejects.toThrow('injected');
    db._atomicWrite = atomic;
    expect(await db.readData('first')).toEqual([]);
    await db.close();
    await open();
    expect(await db.readData('first')).toEqual([]);
    expect(await db.readData('second')).toEqual([{ id: 'duplicate' }]);
    await db.addData('first', { id: 'a', value: 'retry' });
  });

  test('rollback and committed index updates preserve uniqueness and schema after reopen', async () => {
    const schema = {
      type: 'object',
      properties: {
        id: { type: 'string' },
        value: { type: 'string' },
        count: { type: 'number' },
      },
      required: ['value'],
    };
    await db.createTable('first', schema);
    await db.createTable('second', schema);
    expect(db.indexes.has('first_id_idx')).toBe(true);
    expect(db.indexes.has('second_id_idx')).toBe(true);
    await db.createIndex('first', 'value', ['value'], { unique: true });
    const tx = await db.startTransaction();
    await db.addData('first', { id: 'a', value: 'old' }, tx);
    await db.rollbackTransaction(tx);
    await db.addData('first', { id: 'a', value: 'old' });
    await db.updateData('first', { id: 'a' }, { count: 2 });
    await db.updateData('first', { id: 'a' }, { value: 'new' });
    await db.addData('first', { id: 'b', value: 'old' });
    await db.close();
    await open();
    await expect(
      db.addData('first', { id: 'c', value: 'new' })
    ).rejects.toThrow('Unique');
    await expect(db.addData('first', { id: 'invalid' })).rejects.toThrow(
      'required'
    );
    const query = {
      filter: {
        operator: 'and',
        conditions: [{ column: 'value', operator: '==', value: 'new' }],
      },
    };
    expect((await db.queryData('first', query)).map((row) => row.id)).toEqual([
      'a',
    ]);
    await db.deleteData('first', { id: 'a' });
    await db.close();
    await open();
    await db.addData('first', { id: 'c', value: 'new' });
  });

  test.each(['prepared', 'committed'])(
    'crash recovery handles a %s multi-table batch',
    async (phase) => {
      await db.createTable('first');
      await db.createTable('second');
      const before = await fs.readFile(path.join(directory, 'first.db'));
      await db.close();
      const program = `
      const { SlimCryptDB } = require(${JSON.stringify(path.join(__dirname, 'SlimCryptDB.js'))});
      (async () => {
        const db = new SlimCryptDB(process.env.DB_DIR, Buffer.from(process.env.DB_KEY, 'hex'));
        await db.ready();
        const phase = process.env.PHASE;
        if (phase === 'prepared') {
          const atomic = db._atomicWrite.bind(db);
          let writes = 0;
          db._atomicWrite = async (...args) => {
            await atomic(...args);
            if (++writes === 1) process.kill(process.pid, 'SIGKILL');
          };
        } else {
          const wal = db._writeWAL.bind(db);
          db._writeWAL = async (operation) => {
            await wal(operation);
            if (operation.type === 'transaction_commit') process.kill(process.pid, 'SIGKILL');
          };
        }
        const tx = await db.startTransaction();
        await db.addData('first', { id: 'a' }, tx);
        await db.addData('second', { id: 'b' }, tx);
        await db.commitTransaction(tx);
      })().catch((error) => { console.error(error); process.exit(1); });
    `;
      const child = spawnSync(process.execPath, ['-e', program], {
        env: {
          ...process.env,
          DB_DIR: directory,
          DB_KEY: key.toString('hex'),
          PHASE: phase,
        },
        timeout: 10000,
        encoding: 'utf8',
      });
      expect(child.stderr).toBe('');
      expect(child.signal).toBe('SIGKILL');
      // Simulate a stale table image to ensure committed recovery actually redoes.
      if (phase === 'committed')
        await fs.writeFile(path.join(directory, 'first.db'), before);
      await open();
      expect(await db.readData('first')).toEqual(
        phase === 'committed' ? [{ id: 'a' }] : []
      );
      expect(await db.readData('second')).toEqual(
        phase === 'committed' ? [{ id: 'b' }] : []
      );
      await db.close();
      await open();
      expect(await db.readData('first')).toEqual(
        phase === 'committed' ? [{ id: 'a' }] : []
      );
    }
  );

  test('checkpoint retains aged prepare records with their newer commit and table history', async () => {
    await db.createTable('facts');
    await db.addData('facts', { id: 'committed' });
    for (const filename of await fs.readdir(path.join(directory, 'wal'))) {
      if (!filename.endsWith('.log')) continue;
      const file = path.join(directory, 'wal', filename);
      const contents = await fs.readFile(file, 'utf8');
      const entry = db._decryptWALData(contents.trim());
      if (entry.operation.type !== 'transaction_commit') {
        const old = new Date(Date.now() - 48 * 60 * 60 * 1000);
        await fs.utimes(file, old, old);
      }
    }
    await db._checkpoint();
    await db.close();
    await open();
    expect(db.getWALRecoverySummary().failures).toEqual([]);
    expect(await db.readData('facts')).toEqual([{ id: 'committed' }]);
    await db.deleteTable('facts');
    await db._checkpoint();
    await db.close();
    await open();
    expect(db.tableExists('facts')).toBe(false);
  });

  test('drop and recreate does not resurrect old index definitions', async () => {
    await db.createTable('facts');
    await db.createIndex('facts', 'old_unique', ['email'], { unique: true });
    const stale = await fs.readFile(
      path.join(directory, 'indexes', 'old_unique.idx')
    );
    await db.deleteTable('facts');
    await db.createTable('facts');
    await db.addData('facts', { id: 'a', email: 'shared' });
    await db.addData('facts', { id: 'b', email: 'shared' });
    // Even an old index file restored from a stale backup cannot bind to a new table generation.
    await fs.writeFile(
      path.join(directory, 'indexes', 'old_unique.idx'),
      stale
    );
    await db.close();
    await open();
    expect(db.indexes.has('old_unique')).toBe(false);
    expect((await db.readData('facts')).length).toBe(2);
  });

  test('delete then add may reuse an ID within the same transaction', async () => {
    await db.createTable('facts');
    await db.addData('facts', { id: 'x', value: 1 });
    const tx = await db.startTransaction();
    await db.deleteData('facts', { id: 'x' }, tx);
    await db.addData('facts', { id: 'x', value: 2 }, tx);
    await db.commitTransaction(tx);
    await db.close();
    await open();
    expect(await db.readData('facts')).toEqual([{ id: 'x', value: 2 }]);
  });

  test('concurrent WAL producers each receive their own failed or durable acknowledgement', async () => {
    await db.createTable('first');
    await db.createTable('second');
    const a = await db.startTransaction();
    const b = await db.startTransaction();
    await db.addData('first', { id: 'a' }, a);
    await db.addData('second', { id: 'b' }, b);
    let unblock;
    db.walFlushPromise = new Promise((resolve) => {
      unblock = resolve;
    });
    const rename = fs.rename.bind(fs);
    let failed = false;
    const spy = jest.spyOn(fs, 'rename').mockImplementation(async (...args) => {
      if (!failed && args[1].endsWith('.log')) {
        failed = true;
        throw new Error('WAL rename failure');
      }
      return rename(...args);
    });
    const first = db.commitTransaction(a);
    const second = db.commitTransaction(b);
    // Let both commits reach their reserved, queued WAL flushes.
    for (let i = 0; i < 20; i++)
      await new Promise((resolve) => setImmediate(resolve));
    unblock();
    const results = await Promise.allSettled([first, second]);
    spy.mockRestore();
    expect(results.map((result) => result.status)).toEqual([
      'rejected',
      'fulfilled',
    ]);
    expect(await db.readData('first')).toEqual([]);
    expect(await db.readData('second')).toEqual([{ id: 'b' }]);
    await db.close();
    await open();
    expect(await db.readData('first')).toEqual([]);
    expect(await db.readData('second')).toEqual([{ id: 'b' }]);
    expect(db.getWALRecoverySummary().failures).toEqual([]);
  });

  test('a throwing commit listener cannot reject a durable commit', async () => {
    await db.createTable('facts');
    const warning = jest.spyOn(console, 'warn').mockImplementation(() => {});
    db.on('commitTransaction', () => {
      throw new Error('observer failed');
    });
    try {
      await expect(db.addData('facts', { id: 'committed' })).resolves.toEqual({
        id: 'committed',
      });
      expect(warning).toHaveBeenCalled();
    } finally {
      warning.mockRestore();
    }
    await db.close();
    await open();
    expect(await db.readData('facts')).toEqual([{ id: 'committed' }]);
  });

  test('legacy encrypted create/write WAL entries retain schema and rows', async () => {
    await db.createTable(
      'legacy',
      { value: { type: 'string' } },
      { required: ['value'] }
    );
    await db._writeWAL({
      type: 'write',
      tableName: 'legacy',
      data: [{ id: 'legacy', value: 'valid' }],
    });
    await db.close();
    await open();
    expect(await db.readData('legacy')).toEqual([
      { id: 'legacy', value: 'valid' },
    ]);
    await expect(db.addData('legacy', { id: 'invalid' })).rejects.toThrow(
      'required'
    );
  });
});
