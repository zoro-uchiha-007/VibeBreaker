-- Deliberately vulnerable Supabase/PostgreSQL migration
CREATE TABLE orders (
  id uuid PRIMARY KEY,
  user_id uuid NOT NULL,
  total_cents integer NOT NULL
);

CREATE TABLE profiles (
  id uuid PRIMARY KEY,
  user_id uuid NOT NULL,
  email text
);

ALTER TABLE profiles ENABLE ROW LEVEL SECURITY;
CREATE POLICY "profiles_public_all" ON profiles
  FOR SELECT
  USING (true);
