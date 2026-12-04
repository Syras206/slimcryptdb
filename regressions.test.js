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

  const chunkedHistory = async () => {
    await db.createTable('facts');
    await db._checkpoint();
    const manifest = await fs.readFile(
      path.join(directory, 'wal', '.checkpoint')
    );
    const before = await fs.readFile(path.join(directory, 'facts.db'));
    db._legacyTransactionImageLimit = 0;
    const operations = [];
    const write = db._writeWAL.bind(db);
    db._writeWAL = async (operation) => {
      operations.push(operation);
      return write(operation);
    };
    await db.addData('facts', {
      id: 'chunked',
      payload: crypto.randomBytes(800000).toString('base64'),
    });
    const after = await fs.readFile(path.join(directory, 'facts.db'));
    const entries = operations.map((operation, index) => ({
      sequence: index + 2,
      timestamp: 1,
      operation,
      checksum: db._calculateChecksum(operation),
    }));
    const encode = (entry) => db._encryptWALData(entry) + '\n';
    const lines = entries.map(encode);
    return { manifest, before, after, entries, lines, encode };
  };

  const replayHistory = async (history, lines, table) => {
    await db.close();
    const wal = path.join(directory, 'wal');
    for (const name of await fs.readdir(wal))
      if (name.endsWith('.log')) await fs.unlink(path.join(wal, name));
    await fs.writeFile(path.join(wal, '.checkpoint'), history.manifest);
    for (let i = 0; i < lines.length; i++)
      await fs.writeFile(path.join(wal, `wal-fixture-${i}.log`), lines[i]);
    await fs.writeFile(path.join(directory, 'facts.db'), table);
    db = new SlimCryptDB(directory, key);
    return db.ready();
  };

  test.each(['begin', 'image', 'images', 'prepare', 'commit'])(
    'chunked transaction recovery at durable %s boundary',
    async (phase) => {
      const history = await chunkedHistory();
      const seal = history.entries.findIndex(
        ({ operation }) => operation.type === 'transaction_prepare'
      );
      const count = {
        begin: 1,
        image: 2,
        images: seal,
        prepare: seal + 1,
        commit: history.lines.length,
      }[phase];
      expect(
        history.entries.filter(
          ({ operation }) => operation.type === 'transaction_image'
        ).length
      ).toBeGreaterThan(2);
      expect(
        Math.max(...history.lines.map((line) => Buffer.byteLength(line)))
      ).toBeLessThan(3 * 1024 * 1024);
      await replayHistory(
        history,
        history.lines.slice(0, count),
        phase === 'commit' ? history.before : history.after
      );
      const rows = await db.readData('facts');
      expect(rows.map(({ id }) => id)).toEqual(
        phase === 'commit'
          ? ['chunked']
          : phase === 'prepare'
            ? []
            : ['chunked']
      );
      // Unprepared prefixes never install an image; prepared transactions undo, commits redo.
    }
  );

  test.each([
    'index',
    'missing',
    'reordered',
    'data',
    'digest',
    'seal',
    'table',
  ])(
    'invalid chunked history fails before table mutation: %s',
    async (kind) => {
      const history = await chunkedHistory();
      const entries = JSON.parse(JSON.stringify(history.entries));
      const first = entries.findIndex(
        ({ operation }) => operation.type === 'transaction_image'
      );
      if (kind === 'index') entries[first].operation.index++;
      if (kind === 'missing') entries.splice(first, 1);
      if (kind === 'reordered')
        [entries[first], entries[first + 1]] = [
          entries[first + 1],
          entries[first],
        ];
      if (kind === 'data') {
        const data = Buffer.from(entries[first].operation.data, 'base64');
        data[0] ^= 1;
        entries[first].operation.data = data.toString('base64');
      }
      if (kind === 'digest')
        entries[0].operation.tables[0].before.digest = '0'.repeat(64);
      if (kind === 'seal')
        entries.find(
          ({ operation }) => operation.type === 'transaction_prepare'
        ).operation.digest = '0'.repeat(64);
      if (kind === 'table')
        entries[0].operation.tables[0].tableName = '../escape';
      const lines = entries.map((entry, index) =>
        history.encode({
          ...entry,
          sequence: index + 2,
          checksum: db._calculateChecksum(entry.operation),
        })
      );
      const orphan = path.join(directory, 'facts.db.0123456789abcdef.tmp');
      await fs.writeFile(orphan, 'retain until validated');
      await expect(
        replayHistory(history, lines, history.before)
      ).rejects.toThrow();
      expect(await fs.readFile(orphan, 'utf8')).toBe('retain until validated');
      expect(await fs.readFile(path.join(directory, 'facts.db'))).toEqual(
        history.before
      );
    }
  );

  test('chunked recovery supports 80 tables with a 64 file descriptor limit', async () => {
    for (let i = 0; i < 80; i++) await db.createTable(`table_${i}`);
    db._legacyTransactionImageLimit = 0;
    const tx = await db.startTransaction();
    for (let i = 0; i < 80; i++)
      await db.addData(`table_${i}`, { id: String(i) }, tx);
    await db.commitTransaction(tx);
    clearInterval(db.checkpointTimer);
    const program = `
      const { SlimCryptDB } = require(process.env.DB_SOURCE);
      (async () => {
        const db = new SlimCryptDB(process.env.DB_DIR, Buffer.from(process.env.DB_KEY, 'hex'));
        await db.ready();
        for (let i = 0; i < 80; i++) {
          const rows = await db.readData('table_' + i);
          if (rows.length !== 1 || rows[0].id !== String(i)) throw new Error('Incorrect recovery');
        }
        await db.close();
      })().catch(error => { console.error(error); process.exit(1); });
    `;
    const child = spawnSync(
      '/bin/sh',
      [
        '-c',
        'ulimit -n 64; exec "$@"',
        'recovery',
        process.execPath,
        '-e',
        program,
      ],
      {
        env: {
          ...process.env,
          DB_SOURCE: path.join(__dirname, 'SlimCryptDB.js'),
          DB_DIR: directory,
          DB_KEY: key.toString('hex'),
        },
        timeout: 15000,
        encoding: 'utf8',
      }
    );
    expect(child.stderr).toBe('');
    expect(child.status).toBe(0);
  });

  test('SIGKILL recovery leaves private staging files that successful reopen cleans safely', async () => {
    await db.createTable('facts');
    await db._checkpoint();
    const before = await fs.readFile(path.join(directory, 'facts.db'));
    db._legacyTransactionImageLimit = 0;
    await db.addData('facts', { id: 'committed' });
    clearInterval(db.checkpointTimer);
    await fs.writeFile(path.join(directory, 'facts.db'), before);
    const unrelated = path.join(directory, 'facts.db.keep.tmp');
    await fs.writeFile(unrelated, 'preserve');
    const program = `
      const { SlimCryptDB } = require(process.env.DB_SOURCE);
      const fs = require('fs');
      process.umask(0);
      SlimCryptDB.prototype._installStagedImages = async function(images) {
        const report = Array.from(images.values(), image => ({
          path: image.temporary, closed: image.handle === null,
          mode: fs.statSync(image.temporary).mode & 0o777,
        }));
        fs.writeSync(1, JSON.stringify(report));
        process.kill(process.pid, 'SIGKILL');
      };
      new SlimCryptDB(process.env.DB_DIR, Buffer.from(process.env.DB_KEY, 'hex')).ready()
        .catch(error => { console.error(error); process.exit(1); });
    `;
    const child = spawnSync(process.execPath, ['-e', program], {
      env: {
        ...process.env,
        DB_SOURCE: path.join(__dirname, 'SlimCryptDB.js'),
        DB_DIR: directory,
        DB_KEY: key.toString('hex'),
      },
      timeout: 10000,
      encoding: 'utf8',
    });
    expect(child.stderr).toBe('');
    expect(child.signal).toBe('SIGKILL');
    const report = JSON.parse(child.stdout);
    expect(report).toHaveLength(1);
    expect(report[0]).toMatchObject({ closed: true, mode: 0o600 });
    expect(await fs.readFile(path.join(directory, 'facts.db'))).toEqual(before);
    expect((await fs.stat(report[0].path)).isFile()).toBe(true);
    await open();
    expect(await db.readData('facts')).toEqual([{ id: 'committed' }]);
    await expect(fs.stat(report[0].path)).rejects.toMatchObject({
      code: 'ENOENT',
    });
    expect(await fs.readFile(unrelated, 'utf8')).toBe('preserve');
  });

  test('atomic writes create private temporary files under a permissive umask', async () => {
    const rename = fs.rename;
    const modes = [];
    const previousMask = process.umask(0);
    fs.rename = async (source, target) => {
      modes.push((await fs.stat(source)).mode & 0o777);
      return rename(source, target);
    };
    try {
      await db.createTable('private');
      expect(modes.length).toBeGreaterThan(0);
      expect(modes.every((mode) => mode === 0o600)).toBe(true);
    } finally {
      fs.rename = rename;
      process.umask(previousMask);
    }
  });

  test('mixed legacy and chunked transactions replay together', async () => {
    await db.createTable('facts');
    await db.addData('facts', { id: 'legacy' });
    db._legacyTransactionImageLimit = 0;
    await db.addData('facts', { id: 'new' });
    // Simulate process exit without checkpoint cleanup.
    clearInterval(db.checkpointTimer);
    const reopened = new SlimCryptDB(directory, key);
    await reopened.ready();
    expect((await reopened.readData('facts')).map(({ id }) => id)).toEqual([
      'legacy',
      'new',
    ]);
    await reopened.close();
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
    await expect(db.close()).rejects.toThrow('requires recovery');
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

  test.each([
    ['prepared', false],
    ['committed', false],
    ['prepared', true],
    ['committed', true],
  ])(
    'crash recovery handles a %s multi-table batch (chunked=%s)',
    async (phase, chunked) => {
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
        if (process.env.CHUNKED === 'true') db._legacyTransactionImageLimit = 0;
        if (phase === 'prepared') {
          const atomic = db._atomicWrite.bind(db);
          let writes = 0;
          db._atomicWrite = async (...args) => {
            await atomic(...args);
            if (args[0].endsWith('.db') && ++writes === 1) process.kill(process.pid, 'SIGKILL');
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
          CHUNKED: String(chunked),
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

  test('checkpoint retires aged prepare and commit together without resurrecting deleted tables', async () => {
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

  test('an uncertain WAL failure fences concurrent producers until recovery', async () => {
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
      'rejected',
    ]);
    expect(await db.readData('first')).toEqual([]);
    expect(await db.readData('second')).toEqual([]);
    await expect(db.close()).rejects.toThrow('requires recovery');
    await open();
    expect(await db.readData('first')).toEqual([]);
    expect(await db.readData('second')).toEqual([]);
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
    clearInterval(db.checkpointTimer);
    await open();
    expect(await db.readData('legacy')).toEqual([
      { id: 'legacy', value: 'valid' },
    ]);
    await expect(db.addData('legacy', { id: 'invalid' })).rejects.toThrow(
      'required'
    );
  });

  const walFiles = async () =>
    (await fs.readdir(path.join(directory, 'wal'))).filter((name) =>
      name.endsWith('.log')
    );
  const walSize = async () =>
    (
      await Promise.all(
        (await walFiles()).map(
          async (name) =>
            (await fs.stat(path.join(directory, 'wal', name))).size
        )
      )
    ).reduce((sum, size) => sum + size, 0);

  test('actual persisted WAL bytes trigger bounded checkpoints and survive repeated reopen', async () => {
    db.options.checkpointInterval = Infinity;
    db.options.maxWalSize = 32768;
    await db.createTable('facts');
    await db.checkpoint();
    for (let i = 0; i < 24; i++) {
      await db.updateData('facts', {}, { value: i });
      if (i === 0)
        await db.addData('facts', {
          id: 'row',
          value: i,
          payload: 'x'.repeat(1800),
        });
      expect(await walSize()).toBe(db.walBytes);
      expect(db.walBytes).toBeLessThan(db.options.maxWalSize);
    }
    const sequence = db.walSequence;
    await db.close();
    expect(await walFiles()).toEqual([]);
    await open();
    expect(db.walSequence).toBe(sequence);
    expect((await db.readData('facts'))[0].value).toBe(23);
    await db.addData('facts', { id: 'later' });
    await db.close();
    await open();
    expect((await db.readData('facts')).length).toBe(2);
  });

  test('checkpoint manifest excludes old logs left after interrupted cleanup', async () => {
    await db.createTable('facts');
    await db.addData('facts', { id: 'old' });
    await db.deleteTable('facts');
    await db.createTable('facts');
    await db.addData('facts', { id: 'current' });
    const unlink = fs.unlink.bind(fs);
    const spy = jest.spyOn(fs, 'unlink').mockImplementation(async (file) => {
      if (file.endsWith('.log')) throw new Error('injected cleanup failure');
      return unlink(file);
    });
    await expect(db.checkpoint()).rejects.toThrow('cleanup');
    spy.mockRestore();
    expect((await walFiles()).length).toBeGreaterThan(0);
    clearInterval(db.checkpointTimer);
    await open();
    expect(await db.readData('facts')).toEqual([{ id: 'current' }]);
    await db.checkpoint();
    expect(await walFiles()).toEqual([]);
  });

  test('tampered checkpoint manifests fail initialization closed', async () => {
    await db.createTable('facts');
    await db.checkpoint();
    const file = path.join(directory, 'wal', '.checkpoint');
    const contents = await fs.readFile(file, 'utf8');
    const pieces = contents.split(':');
    pieces[1] = (pieces[1][0] === '0' ? '1' : '0') + pieces[1].slice(1);
    await fs.writeFile(file, pieces.join(':'));
    clearInterval(db.checkpointTimer);
    const next = new SlimCryptDB(directory, key);
    await expect(next.ready()).rejects.toThrow('initialization failed');
  });

  test.each(['unknown', 'missing_prepare', 'sequence_gap', 'truncated'])(
    'invalid WAL history fails closed before changing tables: %s',
    async (kind) => {
      await db.createTable('facts');
      await db.checkpoint();
      const before = await fs.readFile(path.join(directory, 'facts.db'));
      const operation =
        kind === 'missing_prepare'
          ? { type: 'transaction_commit', id: 'absent' }
          : { type: 'unknown' };
      const entry = {
        sequence: db.walSequence + (kind === 'sequence_gap' ? 2 : 1),
        operation,
        checksum: db._calculateChecksum(operation),
      };
      const contents =
        db._encryptWALData(entry) + (kind === 'truncated' ? '' : '\n');
      await fs.writeFile(
        path.join(directory, 'wal', 'wal-invalid.log'),
        contents
      );
      clearInterval(db.checkpointTimer);
      const next = new SlimCryptDB(directory, key);
      await expect(next.ready()).rejects.toThrow('initialization failed');
      expect(await fs.readFile(path.join(directory, 'facts.db'))).toEqual(
        before
      );
      await fs.unlink(path.join(directory, 'wal', 'wal-invalid.log'));
    }
  );

  test('DDL cannot replace staged transactions and commit freezes staging', async () => {
    await db.createTable('facts');
    const tx = await db.startTransaction();
    const staged = db.addData('facts', { id: 'accepted' }, tx);
    const committed = db.commitTransaction(tx);
    await expect(db.addData('facts', { id: 'late' }, tx)).rejects.toThrow(
      'staging'
    );
    await staged;
    await expect(db.deleteTable('facts')).rejects.toThrow('active transaction');
    await committed;
    await db.checkpoint();
    expect(await db.readData('facts')).toEqual([{ id: 'accepted' }]);
  });

  test('concurrent automatic writes and checkpoints serialize and close drains accepted writes', async () => {
    await db.createTable('facts');
    const writes = Array.from({ length: 12 }, (_, i) =>
      db.addData('facts', { id: String(i) })
    );
    const checkpoints = [db.checkpoint(), db.checkpoint()];
    const closing = db.close();
    await Promise.all([...writes, ...checkpoints, closing]);
    expect(db.isClosed).toBe(true);
    expect(db.encryptionKey).toBe(null);
    await expect(db.addData('facts', { id: 'closed' })).rejects.toThrow(
      'closed'
    );
    await open();
    expect((await db.readData('facts')).length).toBe(12);
  });

  test.each([false, true])(
    'an uncertain commit append is never undone (chunked=%s)',
    async (chunked) => {
      await db.createTable('facts');
      if (chunked) db._legacyTransactionImageLimit = 0;
      const atomic = db._atomicWrite.bind(db);
      const wal = db._writeWAL.bind(db);
      let committing = false;
      db._writeWAL = async (operation) => {
        committing = operation.type === 'transaction_commit';
        return wal(operation);
      };
      db._atomicWrite = async (...args) => {
        await atomic(...args);
        if (committing && args[0].endsWith('.log'))
          throw new Error('uncertain commit sync');
      };
      await expect(db.addData('facts', { id: 'durable' })).rejects.toThrow(
        'uncertain'
      );
      expect(await db.readData('facts')).toEqual([{ id: 'durable' }]);
      await expect(db.checkpoint()).rejects.toThrow('requires recovery');
      await expect(db.close()).rejects.toThrow('requires recovery');
      await open();
      expect(await db.readData('facts')).toEqual([{ id: 'durable' }]);
    }
  );

  test.each(['before_manifest', 'after_manifest', 'partial_cleanup'])(
    'SIGKILL checkpoint recovery at %s keeps the latest table generation',
    async (phase) => {
      await db.createTable('facts');
      await db.close();
      const program = `
        const { SlimCryptDB } = require(${JSON.stringify(path.join(__dirname, 'SlimCryptDB.js'))});
        const fs = require('fs').promises;
        (async () => {
          const db = new SlimCryptDB(process.env.DB_DIR, Buffer.from(process.env.DB_KEY, 'hex'), { checkpointInterval: Infinity });
          await db.ready();
          await db.addData('facts', { id: 'retired' });
          await db.deleteTable('facts');
          await db.createTable('facts');
          await db.addData('facts', { id: 'latest' });
          const phase = process.env.PHASE;
          if (phase === 'partial_cleanup') {
            const unlink = fs.unlink.bind(fs);
            fs.unlink = async (file) => {
              await unlink(file);
              if (file.endsWith('.log')) process.kill(process.pid, 'SIGKILL');
            };
          } else {
            const atomic = db._atomicWrite.bind(db);
            db._atomicWrite = async (...args) => {
              if (args[0].endsWith('.checkpoint') && phase === 'before_manifest') process.kill(process.pid, 'SIGKILL');
              await atomic(...args);
              if (args[0].endsWith('.checkpoint') && phase === 'after_manifest') process.kill(process.pid, 'SIGKILL');
            };
          }
          await db.checkpoint();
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
      await open();
      expect(await db.readData('facts')).toEqual([{ id: 'latest' }]);
      await db.close();
      await open();
      expect(await db.readData('facts')).toEqual([{ id: 'latest' }]);
    }
  );

  test('crossed transaction locks time out so pending commits and close settle', async () => {
    await db.createTable('a');
    await db.createTable('b');
    db.options.lockTimeout = 20;
    const first = await db.startTransaction();
    const second = await db.startTransaction();
    await db.addData('a', { id: 'first' }, first);
    await db.addData('b', { id: 'second' }, second);
    const stages = [
      db.addData('b', { id: 'cross' }, first),
      db.addData('a', { id: 'cross' }, second),
    ];
    const stageResults = Promise.allSettled(stages);
    const commits = Promise.allSettled([
      db.commitTransaction(first),
      db.commitTransaction(second),
    ]);
    await db.close();
    expect(
      (await stageResults).some((result) => result.status === 'rejected')
    ).toBe(true);
    expect((await commits).some((result) => result.status === 'rejected')).toBe(
      true
    );
    expect(db.lockQueue.size).toBe(0);
    await open();
    expect(db.getWALRecoverySummary().failures).toEqual([]);
  });

  test('checkpoint directory sync failure fences every later mutation', async () => {
    await db.createTable('facts');
    db._syncDirectory = async () => {
      throw new Error('checkpoint directory sync failure');
    };
    await expect(db.checkpoint()).rejects.toThrow('directory sync');
    await expect(db.addData('facts', { id: 'blocked' })).rejects.toThrow(
      'requires recovery'
    );
    await expect(db.close()).rejects.toThrow('requires recovery');
    await open();
    expect(await db.readData('facts')).toEqual([]);
  });

  test('Infinity disables checkpoint scheduling without disabling explicit checkpoint', async () => {
    await db.close();
    db = new SlimCryptDB(directory, key, {
      checkpointInterval: Infinity,
      maxWalSize: Infinity,
    });
    await db.ready();
    expect(db.checkpointTimer).toBe(null);
    await db.createTable('facts');
    expect(db.walBytes).toBeGreaterThan(0);
    await db.checkpoint();
    expect(await walFiles()).toEqual([]);
  });

  test('a same-key checkpoint from a different WAL salt is rejected', async () => {
    await db.createTable('facts');
    await db.checkpoint();
    const otherDirectory = path.join(directory, 'other');
    const other = new SlimCryptDB(otherDirectory, key);
    await other.ready();
    await other.createTable('other');
    await other.close();
    await fs.copyFile(
      path.join(directory, 'wal', '.checkpoint'),
      path.join(otherDirectory, 'wal', '.checkpoint')
    );
    const reopened = new SlimCryptDB(otherDirectory, key);
    await expect(reopened.ready()).rejects.toThrow(
      'Invalid checkpoint manifest'
    );
  });
});
