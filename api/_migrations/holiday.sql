-- Run once on the Master Rota project after deploying the updated client.
begin;
do $$ begin
 if exists(select 1 from public.rota_data where id<>1) then
   raise exception 'Other rota records exist. Check access rules before applying.';
 end if;
 if not exists(select 1 from public.rota_data where id=1 and length(data->>'adminPin')>0)
 then raise exception 'Save the existing rota with an admin PIN before enabling requests'; end if;
end $$;
create schema if not exists rota_private;
revoke all on schema rota_private from public, anon, authenticated;
create table if not exists rota_private.requests (
 ref text primary key default ('HR-'||upper(substr(replace(gen_random_uuid()::text,'-',''),1,12))),
 employee text not null, employee_name text not null, first_day date not null, last_day date not null,
 days jsonb not null, submitted timestamptz not null default now(),
 status text not null default 'Pending' check(status in ('Pending','Approved','Rejected')),
 decided timestamptz, reason text
);
create table if not exists rota_private.attempts (who text primary key, since timestamptz, failures int);
-- Route the old anonymous read/write path through the checked RPC.
revoke all on public.rota_data from public, anon, authenticated;

alter table rota_private.attempts enable row level security;
alter table rota_private.requests enable row level security;
revoke all on rota_private.attempts, rota_private.requests from public,anon,authenticated;
create index if not exists requests_by_employee on rota_private.requests(employee,status,submitted desc);
create or replace function rota_private.checked_rota(op text, args jsonb default '{}') returns jsonb
language plpgsql security definer set search_path = pg_catalog,rota_private as $$
declare
 r jsonb; ver text; emp text:=args->>'id'; pin text:=args->>'pin';
 admin boolean; person text; who_key text; ok boolean; req requests%rowtype;
 d date; last_d date; first_d date; days_list jsonb:='[]'; k text; sh text;
 yr text; used int; allowance numeric; proposed jsonb; history jsonb; now_uk date:=(now() at time zone 'Europe/London')::date;
begin
 -- This app uses its own PIN accounts, never a Supabase Auth identity.
 if auth.uid() is not null then return '{"error":"Use the Master Rota PIN session."}'; end if;
 if op is null then return '{"error":"Action required."}'; end if;
 if op in ('submit','approve','reject','save') then
   select data::jsonb into r from public.rota_data where id=1 for update;
 else
   select data::jsonb into r from public.rota_data where id=1;
 end if;
 if r is null then return '{"error":"Rota unavailable."}'; end if;
 ver:=md5(r::text);
 if op='read' then
   return jsonb_build_object('data',r-array['adminPin','employeePinHashes','teamLog','notes','holidayAllowances','incentiveAllowances'],'version',ver);
 end if;
 admin:=op in ('admin','save','list','approve','reject');
 if not admin and op not in ('mine','submit') then return '{"error":"Unknown action."}'; end if;
 if admin then
   who_key:='manager'; ok:=length(pin)>0 and pin=r->>'adminPin';
 else
   select m->>'name' into person from jsonb_array_elements(r->'members') m where m->>'id'=emp;
   if person is null then return '{"error":"Employee unavailable."}'; end if;
   who_key:='agent:'||emp;
   ok:=pin ~ '^[0-9]{4,12}$' and encode(sha256(convert_to('team-rota-employee-pin:'||emp||':'||pin,'UTF8')),'hex')=r->'employeePinHashes'->>emp;
 end if;
 if exists(select from attempts where who=who_key and failures>=6 and since>now()-interval '5 minutes') then
  return '{"error":"Too many attempts. Please wait five minutes."}';
 end if;
 if ok is not true then
   insert into attempts values(who_key,now(),1) on conflict(who) do update set
    failures=case when attempts.since<now()-interval '5 minutes' then 1 else attempts.failures+1 end,
    since=case when attempts.since<now()-interval '5 minutes' then now() else attempts.since end;
   return '{"error":"Check your PIN or ask your manager to set it."}';
 end if;
 delete from attempts where who=who_key;
 if op='admin' then return jsonb_build_object('data',r-'adminPin','version',ver); end if;
 if op='save' then
   if ver is distinct from args->>'version' then return '{"error":"Rota changed. Refresh before saving to avoid overwriting another edit."}'; end if;
   proposed:=args->'data';
   if jsonb_typeof(proposed->'members') is distinct from 'array' or jsonb_typeof(proposed->'shifts') is distinct from 'object'
    then return '{"error":"Invalid rota."}'; end if;
   r:=r||proposed||jsonb_build_object('adminPin',coalesce(nullif(args->>'newPin',''),pin));
   update public.rota_data set data=r,updated_at=clock_timestamp() where id=1;
   return jsonb_build_object('version',md5(r::text));
 end if;
 if op in ('list','mine') then
   select coalesce(jsonb_agg(to_jsonb(q) order by (q.status='Pending') desc, q.submitted desc),'[]') into history
   from requests q where admin or q.employee=emp;
   return jsonb_build_object('requests',history,'version',ver,
    'annual',r->'holidayAllowances'->emp,'incentive',r->'incentiveAllowances'->emp,
    'shifts',(select coalesce(jsonb_object_agg(key,value),'{}') from jsonb_each(r->'shifts') where starts_with(key,emp||'_')));
 end if;
 if op in ('approve','reject') then
   select * into req from requests where ref=args->>'ref' for update;
   if not found or req.status<>'Pending' then return '{"error":"Request already decided or unavailable. Refresh the list."}'; end if;
   if op='reject' then
     if coalesce(trim(args->>'reason'),'')='' then return '{"error":"Enter a reason."}'; end if;
     update requests set status='Rejected',decided=now(),reason=left(trim(args->>'reason'),500) where ref=req.ref;
     return '{"status":"Rejected"}';
   end if;
   if ver is distinct from args->>'version' then return '{"error":"Rota changed. Refresh and check coverage again."}'; end if;
   emp:=req.employee; first_d:=req.first_day; last_d:=req.last_day;
   if not exists(select from jsonb_array_elements(r->'members') m where m->>'id'=emp)
    then return '{"error":"Employee no longer on rota."}'; end if;
 elsif op='submit' then
   first_d:=(args->>'start')::date; last_d:=(args->>'end')::date;
   if first_d is null or last_d is null or first_d<now_uk or last_d<first_d or last_d>first_d+365
    then return '{"error":"Choose a valid future range of up to 366 days, including today."}'; end if;
   if exists(select from requests where employee=emp and status='Pending' and first_day<=last_d and last_day>=first_d)
    then return '{"error":"These dates overlap a pending request. Check your history."}'; end if;
 else return '{"error":"Unknown action."}'; end if;
 d:=first_d; proposed:=r->'shifts';
 while d<=last_d loop
   k:=emp||'_'||to_char(d,'YYYY-MM-DD'); sh:=proposed->>k;
   if sh='Holiday' then return '{"error":"This period already includes booked holiday."}'; end if;
   if coalesce(sh,'') not in ('','WFH','Incentive day','Dont work','Dependancy leave','Sick leave','Flexi Time taken','FW')
    and coalesce(r->'shiftSettings'->sh->>'attendance','in')='in' then
     days_list:=days_list||jsonb_build_array(to_char(d,'YYYY-MM-DD'));
     proposed:=jsonb_set(proposed,array[k],'"Holiday"');
   end if;
   d:=d+1;
 end loop;
 if days_list='[]' then return '{"error":"No scheduled working days in this period."}'; end if;
 for yr in select distinct left(value,4) from jsonb_array_elements_text(days_list) loop
   select count(*) into used from jsonb_each_text(proposed) where starts_with(key,emp||'_'||yr||'-') and value='Holiday';
   allowance:=coalesce((r->'holidayAllowances'->emp->>yr)::numeric,0);
   if used>allowance then return jsonb_build_object('error','Insufficient holiday allowance for '||yr||'.'); end if;
 end loop;
 if op='submit' then
   insert into requests(employee,employee_name,first_day,last_day,days) values(emp,person,first_d,last_d,days_list) returning * into req;
   return to_jsonb(req);
 end if;
 if days_list<>req.days then return '{"error":"Working dates changed. Reject and ask for a revised request."}'; end if;
 r:=jsonb_set(r,'{shifts}',proposed);
 update public.rota_data set data=r,updated_at=clock_timestamp() where id=1;
 update requests set status='Approved',decided=now() where ref=req.ref;
 return jsonb_build_object('status','Approved','version',md5(r::text));
end $$;
revoke all on function rota_private.checked_rota(text,jsonb) from public;
grant usage on schema rota_private to anon;
grant execute on function rota_private.checked_rota(text,jsonb) to anon;
create or replace function public.master_rota_v1(op text,args jsonb default '{}') returns jsonb
language sql security invoker set search_path = '' as $$
 select rota_private.checked_rota(op,args)
$$;
revoke all on function public.master_rota_v1(text,jsonb) from public,authenticated;
grant execute on function public.master_rota_v1(text,jsonb) to anon;
notify pgrst,'reload schema';
commit;
