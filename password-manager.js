"use strict";

/********* External Imports ********/

const { stringToBuffer, bufferToString, encodeBuffer, decodeBuffer, getRandomBytes } = require("./lib");
const { subtle } = require('crypto').webcrypto;

/********* Constants ********/

const PBKDF2_ITERATIONS = 100000; // number of iterations for PBKDF2 algorithm
const MAX_PASSWORD_LENGTH = 64;   // we can assume no password is longer than this many characters

/********* Implementation ********/
class Keychain {
  
  constructor(kvs, salt, passwordCheck, hmacKey, aesKey) {
    this.data = { 
      kvs : kvs,
      salt : salt,
      passwordCheck : passwordCheck
    };
    this.secrets = {
      hmacKey : hmacKey,
      aesKey : aesKey
    };
  };


  static async init(password) {

    // Generating the salt
    let saltBuf = getRandomBytes(16);
    let saltB64 = encodeBuffer(saltBuf);

    // Importing the password as raw key material for PBKDF2 
    let passKey = await subtle.importKey("raw", stringToBuffer(password), "PBKDF2", false, ["deriveBits"]);
    let masterKeyBits = await subtle.deriveBits({name: "PBKDF2", salt: saltBuf, iterations: PBKDF2_ITERATIONS, hash: "SHA-256"},
      passKey, 256
    );

    // Deriving HMAC key for encrypting domain names
    let masterhmacKey = await subtle.importKey("raw", masterKeyBits, {name: "HMAC", hash: "SHA-256"}, false, ["sign"]);
    let hmacSubKeyBits = await subtle.sign("HMAC", masterhmacKey, stringToBuffer("hmac-key-derivation"));
    let hmacKey = await subtle.importKey("raw", hmacSubKeyBits, {name: "HMAC", hash: "SHA-256"}, false, ["sign"]);

    // Deriving AES key for encrypting passwords
    let aesSubKeyBits = await subtle.sign("HMAC", masterhmacKey, stringToBuffer("aes-key-derivation"));
    let aesKey = await subtle.importKey("raw", aesSubKeyBits, "AES-GCM", false, ["encrypt", "decrypt"]);

    // Password check
    let pwCheck = await subtle.sign("HMAC", hmacKey, stringToBuffer("password-check"));
    let pwCheck64 = encodeBuffer(pwCheck);

    // Keychain creation
    let keychain = new Keychain({}, saltB64, pwCheck64, hmacKey, aesKey);
    return keychain;

  }

  static async load(password, repr, trustedDataCheck) {
    // Initializing Variables
    let contents = JSON.parse(repr);
    let saltBf = decodeBuffer(contents.salt);
    let passwordCheck = contents.passwordCheck;

    // Checksum validation
    if (trustedDataCheck !== undefined) {
      let actualHash = await subtle.digest("SHA-256", stringToBuffer(repr));
      let actualHashB64 = encodeBuffer(actualHash);
      if (actualHashB64 !== trustedDataCheck) {
        throw "Tampering detected: checksum mismatch";
      }
    }

    // Deriving keys from password
    let passKey = await subtle.importKey("raw", stringToBuffer(password), "PBKDF2", false, ["deriveBits"]);
    let masterKeyBits = await subtle.deriveBits({name: "PBKDF2", salt: saltBf, iterations: PBKDF2_ITERATIONS, hash: "SHA-256"},
      passKey, 256
    );

    let masterhmacKey = await subtle.importKey("raw", masterKeyBits, {name: "HMAC", hash: "SHA-256"}, false, ["sign"]);
    let hmacSubKeyBits = await subtle.sign("HMAC", masterhmacKey, stringToBuffer("hmac-key-derivation"));
    let hmacKey = await subtle.importKey("raw", hmacSubKeyBits, {name: "HMAC", hash: "SHA-256"}, false, ["sign"]);

    let aesSubKeyBits = await subtle.sign("HMAC", masterhmacKey, stringToBuffer("aes-key-derivation"));
    let aesKey = await subtle.importKey("raw", aesSubKeyBits, "AES-GCM", false, ["encrypt", "decrypt"]);

    let pwCheck = await subtle.sign("HMAC", hmacKey, stringToBuffer("password-check"));
    let pwCheck64 = encodeBuffer(pwCheck);

    if (pwCheck64 !== passwordCheck) {
      throw "Password check failed!";
    }
 
    // Returning new kechain object
    let newKeychain = new Keychain(contents.kvs, contents.salt, contents.passwordCheck, hmacKey, aesKey);
    return newKeychain;
  };


  async dump() {
    let contents = JSON.stringify(this.data);
    let checksum = await subtle.digest("SHA-256", stringToBuffer(contents));
    let checksum64 = encodeBuffer(checksum);
    return [contents, checksum64];
  };

  async get(name) {
    let domainBuf = stringToBuffer(name);
    let domainHmac = await subtle.sign("HMAC", this.secrets.hmacKey, domainBuf);
    let domainHmacB64 = encodeBuffer(domainHmac);

    if (this.data.kvs[domainHmacB64] === undefined) {
      return null;
    }

    let ivB64 = this.data.kvs[domainHmacB64].iv;
    let encryptedValueB64 = this.data.kvs[domainHmacB64].value;

    let ivBuf = decodeBuffer(ivB64);
    let encryptedValueBuf = decodeBuffer(encryptedValueB64);

    // Decrypting the password, removing the padding of null bytes at the end of the string
    let decryptedValueBuf = await subtle.decrypt({name: "AES-GCM", iv: ivBuf, additionalData: domainBuf}, this.secrets.aesKey, encryptedValueBuf);
    let decryptedValueStr = bufferToString(decryptedValueBuf).replace(/\0+$/, '');

    return decryptedValueStr;
    
  };

  async set(name, value) {
    let domainBuf = stringToBuffer(name);
    let domainHmac = await subtle.sign("HMAC", this.secrets.hmacKey, domainBuf);
    let domainHmacB64 = encodeBuffer(domainHmac);

    let iv = getRandomBytes(12);

    // Setting padding for AES-GCM encryption, so attackers cannot infer the length of the password from the ciphertext length. We can assume no password is longer than 64 characters, so we pad to that length with null bytes.
    let padded = value.padEnd(MAX_PASSWORD_LENGTH, '\0');
    let encryptedValue = await subtle.encrypt({name: "AES-GCM", iv: iv, additionalData: domainBuf}, this.secrets.aesKey, stringToBuffer(padded));
    let encryptedValueB64 = encodeBuffer(encryptedValue);
    let ivB64 = encodeBuffer(iv);

    this.data.kvs[domainHmacB64] = { iv: ivB64, value: encryptedValueB64 };
  };


  async remove(name) {
    let domainBuf = stringToBuffer(name);
    let domainHmac = await subtle.sign("HMAC", this.secrets.hmacKey, domainBuf);
    let domainHmacB64 = encodeBuffer(domainHmac);

    if (this.data.kvs[domainHmacB64] === undefined) {
      return false;
    }

    delete this.data.kvs[domainHmacB64];
    return true;
  };
};

module.exports = { Keychain }
