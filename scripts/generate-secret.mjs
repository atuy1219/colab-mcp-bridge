import { randomBytes } from "node:crypto";

const key = randomBytes(32).toString("hex");
console.log(`TOKEN_ENCRYPTION_KEY=${key}`);
