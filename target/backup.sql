-- vulnlab — kopia zapasowa pozostawiona w webroocie (FILES)
-- FLAGA FILES:
-- flag{files_exp0s3d_b4ckup}

-- Konfiguracja połączenia z bazą (wyciek danych logowania!):
--   db_host = 127.0.0.1
--   db_user = svc
--   db_pass = S3cr3tDbP@ss_9f2c
-- Uwaga: tym hasłem chroniony jest endpoint /internal/report?token=<db_pass>

CREATE TABLE users (id INT, username VARCHAR(32), password VARCHAR(64));
INSERT INTO users VALUES (1, 'admin', 'flag{sqli_un10n_s3l3ct_pwn}');
INSERT INTO users VALUES (2, 'guest', 'guest123');
