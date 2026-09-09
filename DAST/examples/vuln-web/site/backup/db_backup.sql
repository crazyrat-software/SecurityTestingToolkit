-- Fake dump, served from a directory that lists its contents.
CREATE TABLE users (id INT, email TEXT, password_hash TEXT);
INSERT INTO users VALUES (1, 'nobody@example.invalid', 'not-a-real-hash');
