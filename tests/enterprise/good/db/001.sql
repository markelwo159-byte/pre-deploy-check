create table orders (id text primary key, tenant_id text not null, stage int);
alter table orders enable row level security;
create policy tenant_only on orders using (tenant_id = current_setting('app.tenant_id'));
create table audit_log (id bigserial, at timestamptz default now(), actor text, action text);
revoke update, delete on audit_log from app_user;
