const bcrypt = require('bcryptjs');
const express = require('express');

const router = express.Router();
const config = require('config');
const { logWithRequest } = require('./log.js');

const { getDb } = require('./db.js');
const { authenticateModerator } = require('./auth.js');

function escapeRegExp(text) {
    return text.replace(/[-[\]{}()*+?.,\\^$|#\s]/g, '\\$&');
}

async function search(req, res) {
    const searchQuery = escapeRegExp(String(req.query.q).toLowerCase().trim());
    try {
        const db = getDb();
        const [nameResult, emailResult] = await Promise.all([
            db.collection('users').find({ username: { $regex: `${searchQuery}.*`, $options: 'si' } }).toArray(),
            db.collection('users').find({ email: { $regex: `${searchQuery}.*`, $options: 'si' } }).toArray(),
        ]);

        const allResults = [].concat(nameResult).concat(emailResult)
            .map((user) => ({
                username: user.username,
                library: user.library,
                email: user.email,
            }));

        res.json({ results: allResults });
    } catch (err) {
        logWithRequest(req, err);
        res.status(500).json({ message: err });
    }
}

router.get('/moderation/search', (req, res) => {
    authenticateModerator(req, res, search);
});

async function resetPassword(req, res) {
    const username = String(req.body.username).toLowerCase().trim();
    logWithRequest(req, { message: 'MODERATION Reset password start', username });

    try {
        const db = getDb();
        const users = await db.collection('users').find({ username }).toArray();
        if (!users.length) {
            logWithRequest(req, { message: 'MODERATION Reset password for unknown', username });
            return res.status(500).json({ message: 'An error occurred.' });
        }
        const user = users[0];
        require('crypto').randomBytes(12, (ex, buf) => {
            const newPassword = buf.toString('hex');

            bcrypt.genSalt(10, (err, salt) => {
                bcrypt.hash(newPassword, salt, async (err, hash) => {
                    user.password = hash;
                    await db.collection('users').replaceOne({ _id: user._id }, user, { upsert: true });
                    const out = { newPassword };
                    logWithRequest(req, { message: 'MODERATION password changed', username });
                    return res.status(200).json(out);
                });
            });
        });
    } catch (err) {
        logWithRequest(req, { message: 'MODERATION Reset password lookup error', username });
        return res.status(500).json({ message: 'An error occurred' });
    }
}

router.post('/moderation/reset-password', (req, res) => {
    authenticateModerator(req, res, resetPassword);
});

async function clearSession(req, res) {
    const username = String(req.body.username).toLowerCase().trim();
    logWithRequest(req, { message: 'MODERATION Clear session start', username });

    try {
        const db = getDb();
        const users = await db.collection('users').find({ username }).toArray();
        if (!users.length) {
            logWithRequest(req, { message: 'MODERATION Clear session for unknown', username });
            return res.status(500).json({ message: 'An error occurred.' });
        }
        const user = users[0];
        user.token = '';
        await db.collection('users').replaceOne({ _id: user._id }, user, { upsert: true });
        logWithRequest(req, { message: 'MODERATION  Clear session succeeded', username });
        return res.status(200);
    } catch (err) {
        logWithRequest(req, { message: 'MODERATION Clear session lookup error', username });
        return res.status(500).json({ message: 'An error occurred' });
    }
}

router.post('/moderation/clear-session', (req, res) => {
    authenticateModerator(req, res, clearSession);
});

module.exports = router;
