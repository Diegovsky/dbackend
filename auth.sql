create extension if not exists pgcrypto;

-- We put things inside the basic_auth schema to hide
-- them from public view. Certain public procs/views will
-- refer to helpers and tables inside.
create schema if not exists basic_auth;

create table if not exists
basic_auth.users (
  email    text primary key check ( email ~* '^.+@.+\..+$' ),
  pass     text not null check (length(pass) < 512),
  role     name not null check (length(role) < 512)
);

-- user role constraint
create or replace
function basic_auth.check_role_exists() returns trigger
    language plpgsql
    as $$
    begin
      if not exists (select 1 from pg_roles as r where r.rolname = new.role) then
        raise foreign_key_violation using message =
          'unknown database role: ' || new.role;
        return null;
      end if;
      return new;
    end
    $$;

create constraint trigger ensure_user_role_exists
  after insert or update on basic_auth.users
  for each row
  execute procedure basic_auth.check_role_exists();

-- user password encrypt
create or replace function
basic_auth.encrypt_pass() returns trigger as $$
begin
  if tg_op = 'INSERT' or new.pass <> old.pass then
    new.pass = crypt(new.pass, 'salt');
  end if;
  return new;
end
$$ language plpgsql;

create trigger encrypt_pass
  before insert or update on basic_auth.users
  for each row
  execute procedure basic_auth.encrypt_pass();

-- creates roles
CREATE ROLE authenticator LOGIN NOINHERIT NOCREATEDB NOCREATEROLE NOSUPERUSER;
CREATE ROLE anon NOLOGIN;
CREATE ROLE webuser NOLOGIN;
GRANT anon to authenticator;
GRANT USAGE ON SCHEMA basic_auth TO anon;
GRANT SELECT ON TABLE basic_auth.users TO anon;

-- generates jwt
CREATE or replace FUNCTION basic_auth.jwt(IN u basic_auth.users)
  returns text
  AS $$
  SELECT jwt.sign(
    json_build_object(
      'role', u.role ,
      'email', u.email ,
      'exp', extract(epoch from now())::integer + 300 
      
    ),
    current_setting('pgrst.jwt_secret')
  );
$$ LANGUAGE sql STABLE;

-- returns the user if the email and cleartext password match
create or replace function
basic_auth.get_by_creds(email text, pass text) returns basic_auth.users
  language plpgsql
  as $$
    declare
        u basic_auth.users;
    begin
      $2 := crypt($2, 'salt');
      select * into u from basic_auth.users as users
       where users.email = $1
         and users.pass = $2;
      if not FOUND then
        return NULL;
      end if;
      return u;
    end;
  $$;


-- login should be on your exposed schema
create or replace function
api.login(email text, pass text, out token text) as $$
declare
  u basic_auth.users;
begin
  -- check email and password
  u := basic_auth.get_by_creds(email, pass);
  if u is null then
    raise invalid_password using message = 'invalid user or password';
  end if;

  select basic_auth.jwt(u) into token;
end;
$$ language plpgsql security definer;


grant execute on function api.login(text,text) to anon;

CREATE OR REPLACE FUNCTION basic_auth.authenticate() RETURNS void AS $$
DECLARE
  claims json := current_setting('request.jwt.claims', true)::json;
  email text := claims->>'email';
  role text := claims->>'role';
  exp integer := claims->>'exp';
BEGIN
  IF email = 'evil.user@malicious.com' THEN
    RAISE EXCEPTION 'No, you are evil'
      USING HINT = 'Stop being so evil and maybe you can log in';
  END IF;
END
$$ LANGUAGE plpgsql;
