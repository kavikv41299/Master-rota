alter table rota_private.requests
 add column replaces_ref text references rota_private.requests(ref),
 add column prior_shifts jsonb,
 add column ended_at timestamptz,
 drop constraint requests_status_check,
 add constraint requests_status_check check (status in ('Pending','Approved','Rejected','Cancelled','Replaced'));
create unique index one_open_change on rota_private.requests(replaces_ref) where status='Pending';
-- The previous app saved no original shifts. For pre-existing 2027 management
-- bookings only, use the configured weekday/weekend schedule. A newer approval
-- owns any shared date. An empty object records no remaining shifts to undo.
update rota_private.requests q set prior_shifts=(
 select coalesce(jsonb_object_agg(dt,case when extract(isodow from dt::date)>=6 then 'Dont work' else 'Early' end),'{}'::jsonb)
 from jsonb_array_elements_text(q.days) dates(dt)
 where (rota.data->'shifts'->>(q.employee||'_'||dt))=
       case when q.weekend_days ? dt then 'Dont work' else q.leave_type end
 and not exists(select 1 from rota_private.requests newer where newer.employee=q.employee
       and newer.status='Approved' and newer.days ? dt and (newer.decided,newer.ref)>(q.decided,q.ref))
) from public.rota_data rota
where rota.id=1 and q.status='Approved' and q.first_day>=date '2027-01-01' and q.last_day<=date '2027-12-31'
 and exists(select 1 from jsonb_array_elements(rota.data->'members') m
            where m->>'id'=q.employee and m->>'role' in ('Manager','Senior Manager'));

create or replace function rota_private.checked_rota(op text, args jsonb default '{}') returns jsonb
language plpgsql security definer set search_path = pg_catalog,rota_private as $$
declare
 parent requests%rowtype; original_ref text; day_key text; prev jsonb; restored jsonb;
 r jsonb; ver text; emp text:=args->>'id'; pin text:=args->>'pin';
 admin boolean; person text; who_key text; ok boolean; req requests%rowtype;
 d date; last_d date; first_d date; days_list jsonb:='[]'; k text; sh text;
 weekend jsonb; billable jsonb:='[]'; booked jsonb:='[]'; over_quarter date;
 chosen text; explanation text; yr text; used int; allowance numeric; proposed jsonb; history jsonb; now_uk date:=(now() at time zone 'Europe/London')::date;
begin
 -- This app uses its own PIN accounts, never a Supabase Auth identity.
 if auth.uid() is not null then return '{"error":"Use the Master Rota PIN session."}'; end if;
 if op is null then return '{"error":"Action required."}'; end if;
 if op in ('submit','approve','reject','save','cancel') then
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
 if not admin and op not in ('mine','submit','cancel') then return '{"error":"Unknown action."}'; end if;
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
   -- If a manager manually revises an approved date, never restore an obsolete snapshot.
   update requests q set prior_shifts=null where q.status='Approved' and q.prior_shifts is not null
    and exists(select 1 from jsonb_object_keys(q.prior_shifts) d(dt)
     where (r->'shifts'->(q.employee||'_'||dt)) is distinct from (proposed->'shifts'->(q.employee||'_'||dt)));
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
 if op='cancel' then
   select * into parent from requests where ref=args->>'ref' and employee=emp for update;
   if not found or parent.status not in ('Pending','Approved') or parent.status is distinct from args->>'status'
    then return '{"error":"Booking changed. Reopen your history before cancelling."}'; end if;
   if parent.status='Pending' then
     update requests set status='Cancelled',ended_at=now() where ref=parent.ref;
     return jsonb_build_object('status','Cancelled','version',ver);
   end if;
   original_ref:=parent.ref;
 elsif op in ('approve','reject') then
   select * into req from requests where ref=args->>'ref' for update;
   if not found or req.status<>'Pending' then return '{"error":"Request already decided or unavailable. Refresh the list."}'; end if;
   if op='reject' then
     if coalesce(trim(args->>'reason'),'')='' then return '{"error":"Enter a reason."}'; end if;
     update requests set status='Rejected',decided=now(),reason=left(trim(args->>'reason'),500) where ref=req.ref;
     return '{"status":"Rejected"}';
   end if;
   if ver is distinct from args->>'version' then return '{"error":"Rota changed. Refresh and check coverage again."}'; end if;
   original_ref:=req.replaces_ref;
   if original_ref is not null and original_ref is distinct from args->>'replaces_ref'
    then return '{"error":"Refresh to review the original dates before approving."}'; end if;
   weekend:=req.weekend_days;
   if weekend<>'[]' and weekend is distinct from args->'weekend_days' then
    return '{"error":"Refresh Master Rota to review the weekend dates."}'; end if;
   chosen:=req.leave_type;
   if chosen is distinct from coalesce(args->>'leave_type','Holiday') then
    return '{"error":"Leave type changed. Reload Master Rota before approving."}'; end if;
   emp:=req.employee; first_d:=req.first_day; last_d:=req.last_day;
   if not exists(select from jsonb_array_elements(r->'members') m where m->>'id'=emp)
    then return '{"error":"Employee no longer on rota."}'; end if;
 elsif op='submit' then
   original_ref:=nullif(args->>'replaces_ref','');
   if original_ref is not null and exists(select from requests where replaces_ref=original_ref and status='Pending' and employee=emp)
    then return '{"error":"A date change is already pending. Withdraw it before requesting another."}'; end if;
   weekend:=coalesce(args->'weekend_days','[]');
   if jsonb_typeof(weekend)<>'array' then return '{"error":"Invalid weekend selection."}'; end if;
   if jsonb_array_length(weekend)>106 then return '{"error":"Too many weekend dates."}'; end if;
   chosen:=coalesce(args->>'leave_type','Holiday');
   if chosen not in ('Holiday','Incentive day') then return '{"error":"Select a valid leave type."}'; end if;
   explanation:=nullif(trim(regexp_replace(args->>'request_reason','[[:space:]]+',' ','g')),'');
   if length(explanation)>250 then return '{"error":"Keep the reason to 250 characters."}'; end if;
   first_d:=(args->>'start')::date; last_d:=(args->>'end')::date;
   if first_d is null or last_d is null or first_d<now_uk or last_d<first_d or last_d>first_d+365
    then return '{"error":"Choose a valid future range of up to 366 days, including today."}'; end if;
   if exists(select from requests where employee=emp and status='Pending' and first_day<=last_d and last_day>=first_d)
    then return '{"error":"These dates overlap a pending request. Check your history."}'; end if;
 else return '{"error":"Unknown action."}'; end if;
 restored:=r->'shifts';
 if original_ref is not null then
   select * into parent from requests where ref=original_ref and employee=emp and status='Approved' for update;
   if not found or parent.prior_shifts is null then return '{"error":"This booking has no restorable shifts. Contact your manager."}'; end if;
   if parent.first_day<now_uk then return '{"error":"This booking has already started. Contact your manager."}'; end if;
   if op<>'cancel' and (first_d<now_uk or chosen<>parent.leave_type) then
     return '{"error":"Choose upcoming dates and keep the original leave type."}'; end if;
   for day_key in select jsonb_object_keys(parent.prior_shifts) loop
     k:=emp||'_'||day_key;
     if (restored->>k) is distinct from
       (case when parent.weekend_days ? day_key then 'Dont work' else parent.leave_type end)
       then return '{"error":"The rota has changed. Contact your manager to avoid overwriting another shift."}'; end if;
     if parent.prior_shifts->day_key='null'::jsonb then restored:=restored-k;
     else restored:=jsonb_set(restored,array[k],parent.prior_shifts->day_key); end if;
   end loop;
   if op='cancel' then
     r:=jsonb_set(r,'{shifts}',restored);
     update public.rota_data set data=r,updated_at=clock_timestamp() where id=1;
     update requests set status='Cancelled',ended_at=now() where ref=original_ref or (replaces_ref=original_ref and status='Pending');
     return jsonb_build_object('status','Cancelled','version',md5(r::text));
   end if;
 end if;
 d:=first_d; proposed:=restored;
 while d<=last_d loop
   k:=emp||'_'||to_char(d,'YYYY-MM-DD'); sh:=proposed->>k;
   if sh in ('Holiday','Incentive day') then return '{"error":"This period already includes booked holiday or incentive leave."}'; end if;
   -- Blank weekends are reserved only by an explicit selection. Never charge leave for them.
   if coalesce(sh,'')='' and extract(isodow from d)>=6 and weekend ? to_char(d,'YYYY-MM-DD') then
     days_list:=days_list||jsonb_build_array(to_char(d,'YYYY-MM-DD'));
     booked:=booked||jsonb_build_array(to_char(d,'YYYY-MM-DD'));
     proposed:=jsonb_set(proposed,array[k],to_jsonb('Dont work'::text));
   elsif coalesce(sh,'') not in ('','WFH','Incentive day','Dont work','Dependancy leave','Sick leave','Flexi Time taken','FW')
    and coalesce(r->'shiftSettings'->sh->>'attendance','in')='in' then
     days_list:=days_list||jsonb_build_array(to_char(d,'YYYY-MM-DD'));
     if extract(isodow from d)>=6 and weekend ? to_char(d,'YYYY-MM-DD') then
       booked:=booked||jsonb_build_array(to_char(d,'YYYY-MM-DD'));
       proposed:=jsonb_set(proposed,array[k],to_jsonb('Dont work'::text));
     else
       billable:=billable||jsonb_build_array(to_char(d,'YYYY-MM-DD'));
       proposed:=jsonb_set(proposed,array[k],to_jsonb(chosen));
     end if;
   end if;
   d:=d+1;
 end loop;
 if days_list='[]' then return '{"error":"No scheduled working days in this period."}'; end if;
 if booked<>weekend then return '{"error":"Choose only blank or working weekend dates in this range. Refresh if shifts changed."}'; end if;
 if booked<>'[]' then
   -- The Saturday identifies a whole weekend, even across year and quarter boundaries.
   -- The rota row lock serialises submissions and decisions.
   with all_days as (
     select w.value::date as dt from requests q cross join lateral jsonb_array_elements_text(q.weekend_days) w
       where q.employee=emp and q.ref is distinct from original_ref and q.status in ('Pending','Approved')
     union all select value::date from jsonb_array_elements_text(booked)
   ), weekends as (
     select distinct dt-(extract(isodow from dt)::int-6) as sat from all_days
   )
   select date_trunc('quarter',sat::timestamp)::date into over_quarter from weekends
   group by 1 having count(*)>2 order by 1 limit 1;
   if over_quarter is not null then
     return jsonb_build_object('error','Limit of two Don’t work weekends for '||to_char(over_quarter,'Mon YYYY')||' – '||
       to_char(over_quarter+interval '2 months','Mon YYYY')||'. Pending and approved weekends count.');
   end if;
 end if;
 for yr in select distinct left(value,4) from jsonb_array_elements_text(billable) loop
   select count(*) into used from jsonb_each_text(proposed) where starts_with(key,emp||'_'||yr||'-') and value=chosen;
   allowance:=coalesce((r->(case when chosen='Holiday' then 'holidayAllowances' else 'incentiveAllowances' end)->emp->>yr)::numeric,0);
   if used>allowance then return jsonb_build_object('error',case when chosen='Holiday' then 'Insufficient Workday holiday balance for ' else 'Insufficient incentive days for ' end||yr||'.'); end if;
 end loop;
 if op='submit' then
   if original_ref is not null and days_list=parent.days and weekend=parent.weekend_days then
     return '{"error":"Select different working dates or weekend options."}'; end if;
   insert into requests(replaces_ref,employee,employee_name,first_day,last_day,days,leave_type,request_reason,weekend_days) values(original_ref,emp,person,first_d,last_d,days_list,chosen,explanation,booked) returning * into req;
   return to_jsonb(req);
 end if;
 if days_list<>req.days then return '{"error":"Working dates changed. Reject and ask for a revised request."}'; end if;
 select jsonb_object_agg(dt,restored->(emp||'_'||dt)) into prev from jsonb_array_elements_text(days_list) dates(dt);
 if original_ref is not null then
   update requests set status='Replaced',ended_at=now() where ref=original_ref;
 end if;
 r:=jsonb_set(r,'{shifts}',proposed);
 update public.rota_data set data=r,updated_at=clock_timestamp() where id=1;
 update requests set status='Approved',decided=now(),prior_shifts=prev where ref=req.ref;
 return jsonb_build_object('status','Approved','restored',parent.prior_shifts,'leave_type',chosen,'weekend_days',booked,'version',md5(r::text));
end $$;
