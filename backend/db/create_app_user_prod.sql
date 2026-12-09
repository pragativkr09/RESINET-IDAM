-- Run once as Railway MySQL administrator (root) to provision resinet_db and a
-- least-privilege application account accessible from the private Railway network.
-- Replace 'CHANGE_ME_STRONG_APP_PASSWORD' with a strong unique password before executing.

CREATE DATABASE IF NOT EXISTS resinet_db
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;

CREATE USER IF NOT EXISTS 'resinet_app'@'%'
  IDENTIFIED BY 'CHANGE_ME_STRONG_APP_PASSWORD';

GRANT SELECT, INSERT, UPDATE, DELETE, CREATE, INDEX, ALTER, REFERENCES
  ON resinet_db.* TO 'resinet_app'@'%';

FLUSH PRIVILEGES;
