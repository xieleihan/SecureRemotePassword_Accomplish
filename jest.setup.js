const { Crypto } = require('@peculiar/webcrypto');
const { TextEncoder, TextDecoder } = require('util');

// Setup crypto polyfill
const crypto = new Crypto();

// Setup global polyfills
global.TextEncoder = TextEncoder;
global.TextDecoder = TextDecoder;

// Setup window object for browser compatibility
global.window = global.window || {};
global.window.crypto = crypto;
global.window.TextEncoder = TextEncoder;
global.window.TextDecoder = TextDecoder;

// Override crypto if needed
try {
    Object.defineProperty(global, 'crypto', {
        value: crypto,
        writable: true
    });
} catch (e) {
    // crypto is already defined, that's fine
}