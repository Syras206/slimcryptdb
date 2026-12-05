# SlimCryptDB 🔐

**A minimalist encrypted embedded database for Node.js applications**

[![npm version](https://badge.fury.io/js/slimcryptdb.svg)](https://badge.fury.io/js/slimcryptdb)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

SlimCryptDB is a lightweight encrypted database designed for security‑conscious applications, edge computing, IoT devices, and serverless environments where traditional databases may be overkill. It uses only Node.js built‑in modules at runtime and AES‑256‑GCM encryption to provide strong security in a compact package optimized for resource‑constrained environments.

## 🌟 Key Features

### 🛡️ Encryption and Integrity

- **AES-256-GCM Encryption**: Unique IVs per operation with authentication
- **Tamper Evidence**: Dual SHA-256 + GCM integrity checks
- **Secure Key Handling**: CSPRNG-generated keys with optional env storage

### ⚡ Resource-Efficient Design

- **WAL with Crash Recovery**: Atomic transaction protection
- **Selective Compression**: Gzip for large datasets
- **Concurrent Access Control**: Async locking for parallel operations

### 🔧 Developer Ergonomics

- **Full CRUD + Transactions**: Atomic multi-operation support
- **Schema Validation**: Basic JSON type checking
- **Real-Time Events**: Change notifications via EventEmitter
- **Low-Code Setup**: Secure defaults with minimal config

### 📦 Edge/Native Ready

- **Tiny Footprint**: <50KB core implementation
- **Zero Dependencies**: Pure Node.js core modules
- **Cold Start Optimized**: Instant initialization

## 🚀 Quick Start

### Installation

```bash
npm install slimcryptdb
```

### Basic Usage

```javascript
const { SlimCryptDB, generateEncryptionKey } = require('slimcryptdb');

// Generate encryption key (do this once and store securely)
const encryptionKey = generateEncryptionKey();
console.log('Store this key securely:', encryptionKey.toString('hex'));

// Create database instance with the key
const db = new SlimCryptDB('./data', encryptionKey);

// Define schema for data validation
const userSchema = {
  type: 'object',
  properties: {
    id: { type: 'string' },
    name: { type: 'string', minLength: 1, maxLength: 100 },
    email: { type: 'string', format: 'email' },
    age: { type: 'number', minimum: 0, maximum: 150 },
  },
  required: ['name', 'email'],
};

async function quickStart() {
  try {
    await db.ready();
    // Create table with validation
    await db.createTable('users', userSchema);

    // Add data (ID auto-generated if not provided)
    const user = await db.addData('users', {
      name: 'Alice Cooper',
      email: 'alice@example.com',
      age: 30,
    });
    console.log('Created user:', user);

    // Update data
    await db.updateData(
      'users',
      { id: user.id },
      { age: 31, lastLogin: new Date().toISOString() }
    );
    console.log('Updated user age');

    // Query with advanced filtering
    const adults = await db.queryData('users', {
      filter: {
        operator: 'and',
        conditions: [{ column: 'age', operator: '>=', value: 18 }],
      },
      sort: { column: 'name', direction: 'asc' },
    });
    console.log('Adult users:', adults);

    // Delete data
    const deleteCount = await db.deleteData('users', { age: 31 });
    console.log(`Deleted ${deleteCount} users`);
  } catch (error) {
    console.error('Database error:', error);
  } finally {
    await db.close();
  }
}

quickStart();
```

## 🔑 Secure Key Management

### Environment Variables (Recommended)

```javascript
// .env file
SLIMCRYPTDB_KEY = YOUR_KEY_HERE;

// In your application
require('dotenv').config();

const encryptionKey = Buffer.from(process.env.SLIMCRYPTDB_KEY, 'hex');
const db = new SlimCryptDB('./data', encryptionKey);
```

### Key Generation and Storage

```javascript
const { generateEncryptionKey } = require('slimcryptdb');
const fs = require('fs');

// Generate new key (run once during setup)
const key = generateEncryptionKey();

// Store in environment file (don't commit to git!)
fs.appendFileSync('.env', `\nSLIMCRYPTDB_KEY=${key.toString('hex')}\n`);

// Or store in secure key management service
// AWS Secrets Manager, Azure Key Vault, etc.
```

### Production Key Management

```javascript
// Example: AWS Secrets Manager integration
const AWS = require('aws-sdk');
const secretsManager = new AWS.SecretsManager();

async function getDbKey() {
  const secret = await secretsManager
    .getSecretValue({
      SecretId: 'slimcryptdb-encryption-key',
    })
    .promise();

  return Buffer.from(secret.SecretString, 'hex');
}

// Usage
(async () => {
  const encryptionKey = await getDbKey();
  const db = new SlimCryptDB('./data', encryptionKey);
  await db.ready();
  // use db...
})();
```

## 📊 Complete CRUD Operations

### Transaction Management

```javascript
(async () => {
  // Atomic transaction with rollback support
  const txnId = await db.startTransaction('READ_COMMITTED');

  try {
    // Multiple operations in one transaction
    const user = await db.addData(
      'users',
      {
        name: 'Bob Smith',
        email: 'bob@example.com',
      },
      txnId
    );

    await db.updateData(
      'users',
      { id: user.id },
      { verified: true, verifiedAt: new Date().toISOString() },
      txnId
    );

    // Commit all changes atomically
    await db.commitTransaction(txnId);
    console.log('Transaction completed successfully');
  } catch (error) {
    // Automatic rollback on any error
    await db.rollbackTransaction(txnId);
    console.error('Transaction failed:', error);
  }
})();
```

### Advanced Queries

```javascript
(async () => {
  // Complex filtering with multiple conditions
  const premiumUsers = await db.queryData('users', {
    filter: {
      operator: 'and',
      conditions: [
        { column: 'age', operator: '>=', value: 25 },
        { column: 'verified', operator: '==', value: true },
        {
          operator: 'or',
          conditions: [
            { column: 'plan', operator: '==', value: 'premium' },
            { column: 'credits', operator: '>', value: 1000 },
          ],
        },
      ],
    },
    sort: { column: 'lastLogin', direction: 'desc' },
    limit: 50,
    offset: 0,
  });

  // Bulk operations
  const updateCount = await db.updateData(
    'users',
    { verified: false },
    {
      status: 'pending_verification',
      updatedAt: new Date().toISOString(),
    }
  );
  console.log(`Updated ${updateCount} unverified users`);
})();
```

### High-Performance Indexing

```javascript
(async () => {
  // Create indexes for faster queries
  await db.createIndex('users', 'email_idx', ['email'], { unique: true });
  await db.createIndex('users', 'name_age_idx', ['name', 'age']);

  // Queries automatically use appropriate indexes
  const userByEmail = await db.queryData('users', {
    filter: {
      operator: 'and',
      conditions: [
        { column: 'email', operator: '==', value: 'alice@example.com' },
      ],
    },
  }); // Uses email_idx for O(1) lookup
})();
```

## 📡 Real-Time Events

```javascript
// Listen for all data changes
db.on('add', (tableName, data) => {
  console.log(`New ${tableName} record:`, data.id);
  // Trigger real-time updates, notifications, etc.
});

db.on('update', (tableName, recordsUpdated, updateData) => {
  console.log(`Updated ${recordsUpdated.length} ${tableName} records`);
  // Cache invalidation, sync to other systems, etc.
});

db.on('delete', (tableName, recordsDeleted) => {
  console.log(`Deleted ${recordsDeleted.length} ${tableName} records`);
  // Cleanup related data, audit logging, etc.
});

db.on('commitTransaction', (transactionId) => {
  console.log(`Transaction ${transactionId.substring(0, 8)}... committed`);
  // Trigger post-transaction hooks
});
```

## 🔧 Configuration Options

```javascript
const db = new SlimCryptDB('./data', encryptionKey, {
  encrypt: true, // Enable AES-256-GCM encryption (default: true)
  compression: true, // Enable gzip compression (default: true)
  walEnabled: true, // Enable Write-Ahead Logging (default: true)
  syncWrites: true, // Synchronous writes for durability (default: true)
  maxWalSize: 50 * 1024 * 1024, // 50MB checkpoint trigger (default: 100MB)
  checkpointInterval: 30000, // Checkpoint every 30 seconds (default: 30000)
  lockTimeout: 10000, // Lock timeout in milliseconds (default: 10000)
});
```

## 🌐 Why Perfect for Edge Computing

### Minimal Resource Footprint

| Resource         | SlimCryptDB | better-sqlite3 | Traditional DB |
| ---------------- | ----------- | -------------- | -------------- |
| **Install Size** | ~45KB       | ~23MB          | 100MB+         |
| **Memory Usage** | <5MB        | 10-50MB        | 100MB+         |
| **Startup Time** | <50ms       | 100-500ms      | 1000ms+        |
| **Dependencies** | 0           | 15+            | 50+            |

### Edge Computing Benefits

```javascript
(async () => {
  const { SlimCryptDB, generateEncryptionKey } = require('slimcryptdb');
  // Perfect for IoT devices with limited storage
  const encryptionKey = generateEncryptionKey();
  const edgeDb = new SlimCryptDB('/tmp/sensor-data', encryptionKey, {
    compression: true, // Reduces storage by 70-80%
    walEnabled: false, // Disable for ultra-low storage if needed
  });
  await edgeDb.ready();

  // Handles offline scenarios gracefully
  await edgeDb.addData('sensor_readings', {
    deviceId: 'temp-01',
    temperature: 23.5,
    humidity: 45.2,
    timestamp: Date.now(),
    location: { lat: 40.7128, lng: -74.006 },
  });

  // When connection restored, sync with cloud
  const unsyncedData = await edgeDb.queryData('sensor_readings', {
    filter: {
      operator: 'and',
      conditions: [{ column: 'synced', operator: '!=', value: true }],
    },
  });
  // Send unsyncedData to cloud...
})();
```

### Real-World Storage Impact

For edge deployments across multiple devices:

```bash
# Traditional Setup (per device):
# better-sqlite3: 23MB
# 100 edge devices = 2.3GB total

# SlimCryptDB Setup (per device):
# SlimCryptDB: 45KB
# 100 edge devices = 4.5MB total

# Storage savings: 99.8% reduction!
```

### Bandwidth Optimization

```javascript
(async () => {
  const { SlimCryptDB, generateEncryptionKey } = require('slimcryptdb');
  const db = new SlimCryptDB('./data', generateEncryptionKey());
  await db.ready();

  // Efficient for limited bandwidth environments
  const compressedData = await db.queryData('events', {
    filter: {
      operator: 'and',
      conditions: [
        { column: 'timestamp', operator: '>', value: Date.now() - 86400000 },
      ],
    },
  });

  // Built-in compression means smaller sync payloads
  // 1MB uncompressed → ~200KB compressed for transmission
})();
```

## 🛡️ Security Features

### Dependency Security

SlimCryptDB has no runtime npm dependencies; it uses Node.js built-in modules only.
Release 2.2.6 also refreshes and audits the development toolchain, with secure
resolutions for transitive dependencies and zero reported vulnerabilities from
`npm audit`.

### Encryption Details

- **Algorithm**: AES-256-GCM (Authenticated Encryption)
- **Key Size**: 256-bit (32 bytes)
- **IV Generation**: Cryptographically secure random per operation
- **Authentication**: Built-in tamper detection
- **Key Derivation**: PBKDF2 support for password-based keys

### Data Integrity

```javascript
(async () => {
  // Automatic integrity verification (assumes `db` is initialized and ready)
  try {
    const data = await db.readData('sensitive_table', {});
    // Data automatically verified and decrypted
  } catch (error) {
    if (error.message.includes('Decryption failed')) {
      console.error('Data integrity compromised!');
      // Handle potential tampering
    }
  }
})();
```

## 🔄 Migration Guide

### From better-sqlite3

```javascript
// Before (better-sqlite3)
const Database = require('better-sqlite3');
const db = new Database('mydb.sqlite');

const stmt = db.prepare('INSERT INTO users (name, email) VALUES (?, ?)');
stmt.run('Alice', 'alice@example.com');

// After (SlimCryptDB)
const { SlimCryptDB, generateEncryptionKey } = require('slimcryptdb');

(async () => {
  const db = new SlimCryptDB('./data', generateEncryptionKey());
  await db.ready();

  await db.createTable('users', {
    type: 'object',
    properties: {
      name: { type: 'string' },
      email: { type: 'string' },
    },
  });

  await db.addData('users', { name: 'Alice', email: 'alice@example.com' });
})();
```

### From NeDB

```javascript
// Before (NeDB)
const Datastore = require('nedb');
const db = new Datastore({ filename: 'datafile.db', autoload: true });

db.insert({ name: 'Alice', email: 'alice@example.com' }, callback);

// After (SlimCryptDB)
const { SlimCryptDB, generateEncryptionKey } = require('slimcryptdb');

(async () => {
  const db = new SlimCryptDB('./data', generateEncryptionKey());
  await db.ready();
  await db.createTable('users');
  await db.addData('users', { name: 'Alice', email: 'alice@example.com' });
})();
```

## 🚦 Best Practices

### Security

1. **Store encryption keys securely** - use environment variables or key management services
2. **Enable all security features** in production (encryption, WAL, validation)
3. **Regular key rotation** for high-security applications
4. **Monitor database events** for suspicious activity
5. **Backup encrypted databases** regularly

### Performance

1. **Create indexes** for frequently queried fields
2. **Use transactions** for batch operations
3. **Enable compression** for storage-constrained environments
4. **Monitor WAL size** and adjust checkpoint intervals
5. **Choose appropriate isolation levels** for your use case

### Edge Computing

1. **Disable WAL** if storage is extremely limited
2. **Use compression** to maximize storage efficiency
3. **Implement sync strategies** for offline-first applications
4. **Monitor resource usage** on constrained devices
5. **Plan for intermittent connectivity**

## 🤝 Use Cases

### Perfect For:

- **Edge Computing**: Ultralight databases for resource-constrained environments
- **IoT Applications**: Sensor data storage with minimal footprint
- **Serverless Functions**: Zero cold-start overhead, fits in deployment packages
- **Desktop Applications**: Offline-first apps with encrypted local storage
- **Microservices**: Dedicated data storage per service without external dependencies
- **Development & Testing**: Fast setup without Docker or external databases

### Consider Alternatives For:

- **High-concurrency web applications** (>100 concurrent write transactions)
- **Complex analytics workloads** requiring SQL joins and aggregations
- **Multi-node distributed systems** requiring eventual consistency
- **Applications requiring SQL compatibility** with existing tools

## 🧩 Schema Validation Deep Dive

SlimCryptDB includes a lightweight JSON Schema validator to keep your data clean and predictable without adding heavy dependencies.

When validation runs

- On createTable: The schema you pass is normalized and stored for the table.
- On addData: The payload is validated against the table schema before it is written.
- On updateData: The updated record is validated after merging your changes with the existing item, before it is persisted.

Two ways to define schemas

1. Full JSON Schema-style (object with type and properties)

```js
await db.createTable('users', {
  type: 'object',
  properties: {
    id: { type: 'string' },
    name: { type: 'string', minLength: 1, maxLength: 100 },
    email: { type: 'string', pattern: '^.+@.+\\..+$' },
    age: { type: 'number', minimum: 0, maximum: 150 },
  },
  required: ['name', 'email'],
});
```

2. Shorthand schema (properties map) with options.required

```js
await db.createTable(
  'users',
  {
    id: { type: 'string' },
    name: { type: 'string', minLength: 1 },
    email: { type: 'string' },
    age: { type: 'number', minimum: 0 },
  },
  { required: ['name', 'email'] }
);
```

Both forms are normalized internally to a JSON Schema-like structure.

Supported keywords

- type: 'object' | 'string' | 'number' | 'array' (arrays are not deeply validated; see caveats)
- properties: Nested property schemas for type: 'object'
- required: Array of required property names
- number constraints: minimum, maximum
- string constraints: minLength, maxLength, pattern (RegExp is built from the provided string)
- enum: Accept only values in the provided list

Not implemented / ignored (to keep the core minimal)

- format (e.g. 'email') is not enforced
- additionalProperties is not enforced
- items (for arrays) is not enforced (arrays are treated as primitive values for type checking)
- advanced JSON Schema features (oneOf, anyOf, allOf, if/then/else, refs, etc.)

Error messages

- Type mismatch or constraint errors: "Invalid data format: <fieldPath>"
- Missing required properties: "Missing required property: <name>"
- Nested paths are included (e.g., "profile.address.street") to help locate the issue quickly.

Examples

```js
// OK
await db.addData('users', {
  name: 'Alice',
  email: 'alice@example.com',
  age: 30,
});

// Fails (missing required)
await db.addData('users', { name: 'Alice' });
// -> Error: Missing required property: email

// Fails (type/constraint)
await db.addData('users', { name: 42, email: 'a@b.com' });
// -> Error: Invalid data format: name
```

Tips

- Prefer explicit string patterns for emails if you need validation (since format: 'email' is not enforced).
- Use nested properties in your schema to validate deep structures; required applies to direct children of properties.
- Consider creating indexes for fields you frequently query (e.g., email) after defining your schema.

## 📚 API Reference

### Core Methods

#### Database Management

- `new SlimCryptDB(databaseDir, encryptionKey, options)` - Create database instance
- `createTable(tableName, schema?, options?)` - Create table with optional validation; supports shorthand schema with `options.required`; returns table name
- `deleteTable(tableName)` - Remove table and all data
- `tableExists(tableName)` - Check if table exists
- `close()` - Graceful shutdown with cleanup

#### CRUD Operations

- `addData(tableName, data, transactionId?)` - Insert data with validation
- `readData(tableName, query?)` - Simple filtering and retrieval
- `updateData(tableName, filter, updateData, transactionId?)` - Update matching records
- `deleteData(tableName, filter, transactionId?)` - Delete matching records
- `queryData(tableName, query)` - Advanced queries with filtering, sorting, pagination

#### Transaction Management

- `startTransaction(isolationLevel?)` - Begin atomic transaction
- `commitTransaction(transactionId)` - Commit all operations
- `rollbackTransaction(transactionId)` - Rollback on error

#### Performance & Monitoring

- `createIndex(tableName, indexName, columns, options?)` - Create performance indexes
- `dropIndex(indexName)` - Remove index
- `getStats()` - Database statistics and metrics

### Utility Functions

- `generateEncryptionKey()` - Generate secure 256-bit key
- `createSecureDatabase(databaseDir, encryptionKey?, options?)` - Factory with secure defaults

## 🐛 Troubleshooting

### Common Issues

```javascript
// Issue: "Decryption failed"
// Cause: Wrong encryption key or corrupted data
// Solution: Verify key and check backups

// Issue: "Lock timeout"
// Cause: Long-running transactions
// Solution: Increase lockTimeout or optimize queries

// Issue: High memory usage
// Cause: Large result sets
// Solution: Use pagination with limit/offset

(async () => {
  const { SlimCryptDB, generateEncryptionKey } = require('slimcryptdb');
  const db = new SlimCryptDB('./data', generateEncryptionKey());
  await db.ready();

  const page = 0; // example page index
  const results = await db.queryData('large_table', {
    limit: 100,
    offset: page * 100,
    sort: { column: 'id', direction: 'asc' },
  });
  console.log(results);
})();
```

## 🤝 Contributing

We welcome contributions! Please see our [Contributing Guide](CONTRIBUTING.md) for details.

### Running Tests

```bash
npm test # Run all tests
npm run test:security # Run security tests
```

## 📄 License

MIT License - see [LICENSE](LICENSE) file for details.

## 🙏 Acknowledgments

SlimCryptDB is built with security and performance in mind, leveraging:

- Node.js crypto module for secure encryption
- JSON Schema for robust data validation
- Write-Ahead Logging principles for data integrity
- Modern compression algorithms for storage efficiency

---

**Ready to secure your edge applications?** Start with SlimCryptDB today and join developers building the next generation of secure, distributed applications.

```bash
npm install slimcryptdb
```

### Transaction recovery and operational limits

Transactions stage row and index changes, validate all affected tables, and record
an encrypted prepare/commit batch. Recovery undoes interrupted batches and replays
committed batches. Existing encrypted files and legacy WAL records remain readable;
older versions cannot read the new transaction records, so do not downgrade a
database written by this version.

WAL and snapshot writes use a temporary file, file fsync, atomic rename, and
directory fsync. Checkpoints sync current table and index snapshots before
publishing the versioned `wal/.checkpoint` manifest. With encryption enabled, the
manifest is authenticated with AES-256-GCM; `encrypt: false` provides a checksum
only. The manifest records the sequence cutoff and retired filenames so logs left
by interrupted deletion cannot resurrect old data. Do not remove this file or
use an older reader after checkpointing. Existing databases without a manifest
are recovered and checkpointed before accepting new writes.

`await db.checkpoint()` serializes a checkpoint with commits and table/index
changes. Automatic checkpoints count actual persisted WAL bytes and run after a
complete mutation reaches `maxWalSize`. The threshold is a trigger, not a hard
file-size limit: a full mutation can temporarily exceed it, and full-table images
make an individual large transaction expensive. `Infinity` disables the size
trigger or timer when supplied as `maxWalSize` or `checkpointInterval`, respectively.
Retired logs are deleted without age-based cleanup. Recovery streams history in
validation and replay passes; memory still includes individual WAL records and
active transaction images.

Close rejects new mutations, drains accepted writes, flushes and checkpoints, then
wipes keys. Uncommitted explicit transactions are discarded. A storage error that
could have persisted a write fences further mutations and checkpointing; close
rejects without wiping keys. Discard that instance and reopen with the original
key to recover. A rejected commit may already be durable if its final WAL write
had an uncertain outcome; recovery decides from authenticated records. Corrupt,
unknown, incomplete, or ambiguously ordered WAL history fails initialization
closed rather than silently skipping entries. Interrupted prepares with a valid
ordered history are undone.

Regression tests exercise abrupt process termination and injected I/O failures;
they do not establish hardware power-loss behavior. The filesystem must support
file and directory fsync and atomic same-directory rename. Readers can observe
intermediate table replacements during a multi-table commit; serialize reads with
writes when an application needs a consistent cross-table view. The isolation-level
argument does not provide snapshot isolation. Use one database instance per
directory; independent writers are not coordinated.
