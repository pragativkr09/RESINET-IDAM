-- Run this script once as a MySQL administrator (e.g. root) to initialize
-- the resinet_db database and dedicated least-privilege application user.
-- Replace 'CHANGE_ME_STRONG_APP_PASSWORD' with the same password placed in .env.

CREATE DATABASE IF NOT EXISTS resinet_db
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;

CREATE USER IF NOT EXISTS 'resinet_app'@'localhost'
  IDENTIFIED BY 'CHANGE_ME_STRONG_APP_PASSWORD';

CREATE USER IF NOT EXISTS 'resinet_app'@'127.0.0.1'
  IDENTIFIED BY 'CHANGE_ME_STRONG_APP_PASSWORD';

GRANT SELECT, INSERT, UPDATE, DELETE, CREATE, INDEX, ALTER, REFERENCES
  ON resinet_db.* TO 'resinet_app'@'localhost';

GRANT SELECT, INSERT, UPDATE, DELETE, CREATE, INDEX, ALTER, REFERENCES
  ON resinet_db.* TO 'resinet_app'@'127.0.0.1';

FLUSH PRIVILEGES;
