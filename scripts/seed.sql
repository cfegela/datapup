-- Default system_admin user seed (password: admin123, must change password on first login)
INSERT INTO users (id, email, password_hash, role, first_name, last_name, is_active, must_change_password)
VALUES (
    '00000000-0000-4000-8000-000000000001',
    'admin@datapup.io',
    'pbkdf2_sha256$100000$Z6aDRjiD2VN5vOi1B_5qzQ$8tRNqMcHfS2671CkFzwBLuIJinaTFvdWFFTus0yhOw4',
    'system_admin',
    'System',
    'Administrator',
    1,
    1
)
ON CONFLICT (email) DO NOTHING;
