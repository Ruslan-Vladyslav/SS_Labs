require('dotenv').config();

const express = require('express');
const { auth } = require('express-oauth2-jwt-bearer');
const crypto = require('crypto');
const path = require('path');
const fs = require('fs');
const { randomUUID } = require('crypto');

const app = express();
const port = process.env.PORT || 3000;

app.use(express.json());
app.use(express.urlencoded({ extended: true }));

const requiredEnv = [
    'AUTH0_DOMAIN',
    'AUTH0_CLIENT_ID',
    'AUTH0_CLIENT_SECRET',
    'AUTH0_AUDIENCE',
    'AUTH0_CONNECTION'
];

for (const key of requiredEnv) {
    if (!process.env[key]) {
        throw new Error(`Missing environment variable: ${key}`);
    }
}

const domain = process.env.AUTH0_DOMAIN;
const clientId = process.env.AUTH0_CLIENT_ID;
const clientSecret = process.env.AUTH0_CLIENT_SECRET;
const audience = process.env.AUTH0_AUDIENCE;
const connection = process.env.AUTH0_CONNECTION;

const checkJwt = auth({
    issuerBaseURL: `https://${domain}/`,
    audience: audience
});

const encryptionKey = Buffer.from(
    process.env.ENCRYPTION_KEY,
    'base64'
);

if (encryptionKey.length !== 32) {
    throw new Error('encryption key must be 32 bytes');
}

class Session {
    #sessions = {};

    constructor() {
        try {
            this.#sessions = JSON.parse(
                fs.readFileSync('./sessions.json', 'utf8')
            );
        } catch (error) {
            this.#sessions = {};
        }
    }

    #storeSessions() {
        fs.writeFileSync(
            './sessions.json',
            JSON.stringify(this.#sessions, null, 2),
            'utf8'
        );
    }

    set(key, value) {
        this.#sessions[key] = value || {};
        this.#storeSessions();
    }

    get(key) {
        return this.#sessions[key];
    }

    create() {
        const sessionId = randomUUID();
        this.set(sessionId, {});
        return sessionId;
    }

    destroy(sessionId) {
        delete this.#sessions[sessionId];
        this.#storeSessions();
    }
}

const sessions = new Session();

app.use((req, res, next) => {
    let sessionId = req.get('Authorization');
    let currentSession = sessionId ? sessions.get(sessionId) : null;

    if (!currentSession) {
        sessionId = sessions.create();
        currentSession = sessions.get(sessionId);
    }

    req.sessionId = sessionId;
    req.session = currentSession;

    res.on('finish', () => {
        if (!req.destroySession) {
            sessions.set(req.sessionId, req.session);
        }
    });

    next();
});



async function auth0Request(url, options) {
    const response = await fetch(url, options);
    const data = await response.json();

    if (!response.ok) {
        throw new Error(data.error_description || data.message || data.error || 'Auth0 request failed');
    }

    return data;
}

let managementToken = null;
let managementTokenExpiresAt = 0;

async function getManagementToken() {
    if (managementToken && Date.now() < managementTokenExpiresAt - 60000) {
        return managementToken;
    }

    const body = new URLSearchParams({
        grant_type: 'client_credentials',
        client_id: clientId,
        client_secret: clientSecret,
        audience: audience,
        scope: 'create:users'
    });

    const data = await auth0Request(
        `https://${domain}/oauth/token`,
        {
            method: 'POST',
            headers: {
                'Content-Type': 'application/x-www-form-urlencoded'
            },
            body
        }
    );

    managementToken = data.access_token;
    managementTokenExpiresAt = Date.now() + data.expires_in * 1000;

    return managementToken;
}

async function refreshUserToken(session) {
    if (Date.now() < session.expiresAt - 25 * 60 * 60 * 1000) {
        return;
    }

    if (!session.refreshToken) {
        throw new Error('Refresh Token is unavailable');
    }

    const body = new URLSearchParams({
        grant_type: 'refresh_token',
        client_id: clientId,
        client_secret: clientSecret,
        refresh_token: session.refreshToken
    });

    const data = await auth0Request(
        `https://${domain}/oauth/token`,
        {
            method: 'POST',
            headers: {
                'Content-Type': 'application/x-www-form-urlencoded'
            },
            body
        }
    );
    session.accessToken = data.access_token;
    session.expiresAt = Date.now() + data.expires_in * 1000;

    if (data.refresh_token) {
        session.refreshToken = data.refresh_token;
    }

    console.log('User Access Token successfully refreshed');
}

function encryptPayload(payload) {
    const iv = crypto.randomBytes(12);

    const cipher = crypto.createCipheriv(
        'aes-256-gcm',
        encryptionKey,
        iv
    );

    const encrypted = Buffer.concat([
        cipher.update(JSON.stringify(payload), 'utf8'),
        cipher.final()
    ]);

    const authTag = cipher.getAuthTag();

    return {
        algorithm: 'AES-256-GCM',
        iv: iv.toString('base64'),
        authTag: authTag.toString('base64'),
        encryptedData: encrypted.toString('base64')
    };
}

function decryptPayload(encryptedPayload) {
    const decipher = crypto.createDecipheriv(
        'aes-256-gcm',
        encryptionKey,
        Buffer.from(encryptedPayload.iv, 'base64')
    );

    decipher.setAuthTag(
        Buffer.from(encryptedPayload.authTag, 'base64')
    );

    const decrypted = Buffer.concat([
        decipher.update(
            Buffer.from(encryptedPayload.encryptedData, 'base64')
        ),
        decipher.final()
    ]);

    return JSON.parse(decrypted.toString('utf8'));
}

app.get('/', async (req, res) => {
    if (!req.session.username) {
        return res.sendFile(path.join(__dirname, 'index.html'));
    }

    try {
        await refreshUserToken(req.session);

        return res.json({
            username: req.session.username,
            tokenExpiresAt: req.session.expiresAt
        });
    } catch (error) {
        console.error('Session validation error:', error.message);

        sessions.destroy(req.sessionId);
        req.destroySession = true;

        return res.status(401).json({
            error: 'Session expired. Please log in again.'
        });
    }
});

app.post('/api/login', async (req, res) => {
    const { login, password } = req.body;

    if (!login || !password) {
        return res.status(400).json({
            error: 'Email and password are required'
        });
    }

    try {
        const body = new URLSearchParams({
            grant_type: 'password',
            username: login,
            password: password,
            client_id: clientId,
            client_secret: clientSecret,
            audience: audience,
            scope: 'openid profile email offline_access'
        });

        const data = await auth0Request(
            `https://${domain}/oauth/token`,
            {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/x-www-form-urlencoded'
                },
                body
            }
        );

        req.session.username = login;
        req.session.accessToken = data.access_token;
        req.session.refreshToken = data.refresh_token || null;
        req.session.expiresAt = Date.now() + data.expires_in * 1000;

        return res.json({
            token: req.sessionId,
            username: login
        });

    } catch (error) {
        console.error('Login error:', error.message);

        return res.status(401).json({
            error: 'Invalid email or password'
        });
    }
});

app.post('/api/register', async (req, res) => {
    const { email, password } = req.body;

    if (!email || !password) {
        return res.status(400).json({
            error: 'Email and password are required'
        });
    }

    try {
        const token = await getManagementToken();

        const user = await auth0Request(
            `https://${domain}/api/v2/users`,
            {
                method: 'POST',
                headers: {
                    Authorization: `Bearer ${token}`,
                    'Content-Type': 'application/json'
                },
                body: JSON.stringify({
                    email: email,
                    password: password,
                    connection: connection
                })
            }
        );

        return res.status(201).json({
            message: 'User successfully registered',
            user_id: user.user_id,
            email: user.email
        });

    } catch (error) {
        console.error('Registration error:', error.message);

        return res.status(400).json({
            error: error.message
        });
    }
});

app.get('/api/session', async (req, res) => {
    if (!req.session.username) {
        return res.status(401).json({
            error: 'User is not authenticated'
        });
    }

    try {
        await refreshUserToken(req.session);

        return res.json({
            username: req.session.username,
            expiresAt: req.session.expiresAt,
            message: 'Access Token is valid'
        });

    } catch (error) {
        console.error('Token refresh error:', error.message);

        sessions.destroy(req.sessionId);
        req.destroySession = true;

        return res.status(401).json({
            error: 'Session expired. Please log in again.'
        });
    }
});

app.post('/api/logout', (req, res) => {
    sessions.destroy(req.sessionId);
    req.destroySession = true;

    res.json({
        message: 'Successfully logged out'
    });
});

app.listen(port, () => {
    console.log(`Example app listening on http://localhost:${port}`);
});

app.get('/api/protected', checkJwt, (req, res) => {
    return res.json({
        message: 'JWT token successfully verified',
        status: 'Authorized',
        payload: req.auth.payload
    });
});

app.get('/api/verify-token', (req, res, next) => {
    if (!req.session.username || !req.session.accessToken) {
        return res.status(401).json({
            error: 'User is not authenticated'
        });
    }

    req.headers.authorization =
        `Bearer ${req.session.accessToken}`;

    checkJwt(req, res, next);
}, (req, res) => {
    const encryptedPayload = encryptPayload(req.auth.payload);

    res.json({
        message: 'JWT signature successfully verified',
        status: 'Valid',
        username: req.session.username,

        encryption: {
            message: 'JWT payload encrypted',
            algorithm: 'AES-256-GCM',
            encryptedPayload: encryptedPayload
        }
    });
});


app.get('/api/encrypt-payload', (req, res, next) => {
    if (!req.session.username || !req.session.accessToken) {
        return res.status(401).json({
            error: 'User is not authenticated'
        });
    }

    req.headers.authorization =
        `Bearer ${req.session.accessToken}`;

    checkJwt(req, res, next);

}, (req, res) => {
    const encryptedPayload = encryptPayload(req.auth.payload);

    res.json({
        message: 'JWT payload successfully encrypted!',
        algorithm: 'AES-256-GCM',
        encryptedPayload: encryptedPayload
    });
});

app.post('/api/decrypt-payload', (req, res) => {
    if (!req.session.username || !req.session.accessToken) {
        return res.status(401).json({
            error: 'User is not authenticated'
        });
    }

    try {
        const decryptedPayload = decryptPayload(
            req.body.encryptedPayload
        );

        res.json({
            message: 'JWT payload successfully decrypted!',
            status: 'Success',
            decryptedPayload: decryptedPayload
        });

    } catch (error) {
        res.status(400).json({
            error: 'Decryption failed. Invalid encrypted data.'
        });
    }
});
