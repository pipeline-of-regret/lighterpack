const { MongoClient } = require('mongodb');
const config = require('config');

let db;

async function connectDb() {
    let url = config.get('databaseUrl');

    // Handle legacy mongojs-style URLs (e.g. "localhost/lighterpack")
    if (!url.startsWith('mongodb://') && !url.startsWith('mongodb+srv://')) {
        url = `mongodb://${url}`;
    }

    const client = new MongoClient(url);
    await client.connect();

    // Extract database name from URL
    const dbName = new URL(url).pathname.replace(/^\//, '');
    db = client.db(dbName);

    return db;
}

function getDb() {
    if (!db) {
        throw new Error('Database not initialized. Call connectDb() first.');
    }
    return db;
}

module.exports = { connectDb, getDb };
