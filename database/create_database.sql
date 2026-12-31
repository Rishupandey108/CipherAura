-- Run in MySQL 8 as a database administrator. Choose a unique long password.
-- Replace CHANGE_THIS_STRONG_PASSWORD before executing.
CREATE DATABASE IF NOT EXISTS securevault CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
CREATE USER IF NOT EXISTS 'securevault'@'localhost' IDENTIFIED BY 'CHANGE_THIS_STRONG_PASSWORD';
GRANT SELECT, INSERT, UPDATE, DELETE, CREATE, INDEX, ALTER, REFERENCES ON securevault.* TO 'securevault'@'localhost';
FLUSH PRIVILEGES;
-- The application automatically initializes all tables (including password_resets) on startup.
USE securevault;
