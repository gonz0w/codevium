-- SPDX-License-Identifier: BSD-3-Clause
-- Admission candidate, format 2. Install roles before this DDL; runtime owns none.
-- codevium_anchor is installer-owned and MUST NOT be in portable backups.
CREATE SCHEMA codevium;
CREATE SCHEMA codevium_anchor;
REVOKE ALL ON SCHEMA codevium,codevium_anchor FROM PUBLIC;
CREATE TABLE codevium_anchor.runtime (
 singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton),
 instance_nonce text NOT NULL CHECK(instance_nonce ~ '^[0-9a-f]{32}$'),
 security_epoch bigint NOT NULL DEFAULT 0 CHECK(security_epoch>=0),
 snapshot_digest text CHECK(snapshot_digest ~ '^[0-9a-f]{64}$'),
 active boolean NOT NULL DEFAULT false,
 lock_pad boolean NOT NULL DEFAULT false
);
CREATE TABLE codevium.authority_snapshots (
 epoch bigint PRIMARY KEY CHECK(epoch>0), digest text UNIQUE NOT NULL CHECK(digest ~ '^[0-9a-f]{64}$'),
 operation_id text NOT NULL UNIQUE CHECK(operation_id ~ '^[0-9a-f]{32}$'),
 body bytea NOT NULL CHECK(octet_length(body)<=16777216),
 signature bytea NOT NULL CHECK(octet_length(signature)=64), UNIQUE(epoch,digest)
);
CREATE TABLE codevium.trust_roots (
 id text PRIMARY KEY CHECK(id ~ '^[0-9a-f]{64}$'),
 certificate bytea NOT NULL CHECK(octet_length(certificate)<=16384),
 epoch bigint NOT NULL CHECK(epoch>0), revoked boolean NOT NULL
);
CREATE TABLE codevium.server_meta (
 singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton),
 schema_version integer NOT NULL CHECK(schema_version=2),
 activation_nonce text NOT NULL CHECK(activation_nonce ~ '^[0-9a-f]{32}$'),
 resource_incarnation text NOT NULL CHECK(resource_incarnation ~ '^[0-9a-f]{64}$'),
 security_epoch bigint NOT NULL,
 snapshot_digest text NOT NULL,
 mode text NOT NULL CHECK(mode IN ('recovering','active')),
 pending_security_operation text CHECK(pending_security_operation ~ '^[0-9a-f]{32}$'),
 lock_pad boolean NOT NULL DEFAULT false,
 FOREIGN KEY(security_epoch,snapshot_digest) REFERENCES codevium.authority_snapshots(epoch,digest),
 CHECK(mode<>'active' OR pending_security_operation IS NULL)
);
CREATE TABLE codevium.principals (
 id text PRIMARY KEY CHECK(id ~ '^[0-9a-f]{32}$'),
 class text NOT NULL CHECK(class IN ('agent','runner','verifier','controller')),
 cert_sha256 text UNIQUE NOT NULL CHECK(cert_sha256 ~ '^[0-9a-f]{64}$'),
 certificate bytea NOT NULL CHECK(octet_length(certificate)<=16384),
 credential_epoch bigint NOT NULL CHECK(credential_epoch>0),
 revoked boolean NOT NULL, not_after timestamptz NOT NULL,
 evidence_key bytea CHECK(octet_length(evidence_key)=32), global_actions text[] NOT NULL DEFAULT '{}',
 controller_charter bytea CHECK(octet_length(controller_charter)<=65536),
 lock_pad boolean NOT NULL DEFAULT false,
 CHECK((class='controller')=(controller_charter IS NOT NULL)),
 CHECK(class='controller' OR cardinality(global_actions)=0)
);
-- Security changes intentionally retain pending work across transactions. Unlike
-- public request reservations, this is recovery debt, never an effectless success.
CREATE TABLE codevium.security_operations (
 id text PRIMARY KEY CHECK(id ~ '^[0-9a-f]{32}$'),
 principal_id text NOT NULL REFERENCES codevium.principals(id),
 method text NOT NULL CHECK(method='POST'), route text NOT NULL CHECK(octet_length(route)<=256),
 body_digest text NOT NULL CHECK(body_digest ~ '^[0-9a-f]{64}$'),
 body bytea NOT NULL CHECK(octet_length(body)<=65536),
 expected_epoch bigint NOT NULL CHECK(expected_epoch>0),
 planned_snapshot bytea NOT NULL CHECK(octet_length(planned_snapshot)<=16777216),
 state text NOT NULL CHECK(state IN ('pending','witnessed','complete')),
 response bytea CHECK(octet_length(response)<=1048576), status integer CHECK(status BETWEEN 200 AND 599),
 CHECK((response IS NULL)=(status IS NULL)), CHECK((state='complete')=(response IS NOT NULL))
);
ALTER TABLE codevium.server_meta ADD FOREIGN KEY(pending_security_operation) REFERENCES codevium.security_operations(id);
CREATE TABLE codevium.projects (
 id text PRIMARY KEY CHECK(id ~ '^[0-9a-f]{32}$'),
 name text NOT NULL CHECK(octet_length(name) BETWEEN 1 AND 128),
 source_profile text NOT NULL CHECK(source_profile='codevium.server-source/v1')
);
CREATE TABLE codevium.memberships (
 project_id text REFERENCES codevium.projects(id), principal_id text REFERENCES codevium.principals(id),
 epoch bigint NOT NULL CHECK(epoch>0), revoked boolean NOT NULL,
 actions text[] NOT NULL CHECK(cardinality(actions) BETWEEN 1 AND 32),
 lock_pad boolean NOT NULL DEFAULT false,
 PRIMARY KEY(project_id,principal_id)
);
-- Public verifier material projected atomically from the security snapshot.
-- Membership actions remain private to their actor; verification needs peer keys.
CREATE TABLE codevium.project_keys (
 project_id text REFERENCES codevium.projects(id), principal_id text REFERENCES codevium.principals(id),
 credential_epoch bigint NOT NULL CHECK(credential_epoch>0), revoked boolean NOT NULL,
 certificate bytea NOT NULL CHECK(octet_length(certificate)<=16384),
 evidence_key bytea CHECK(octet_length(evidence_key)=32),
 PRIMARY KEY(project_id,principal_id)
);
CREATE TABLE codevium.policies (
 project_id text REFERENCES codevium.projects(id), id text CHECK(id ~ '^[0-9a-f]{64}$'),
 body bytea NOT NULL CHECK(octet_length(body)<=1048576), PRIMARY KEY(project_id,id)
);
CREATE TABLE codevium.project_authority (
 project_id text PRIMARY KEY REFERENCES codevium.projects(id),
 version bigint NOT NULL CHECK(version>0), policy_epoch bigint NOT NULL CHECK(policy_epoch>0),
 charter_id text NOT NULL, lock_pad boolean NOT NULL DEFAULT false,
 FOREIGN KEY(project_id,charter_id) REFERENCES codevium.policies(project_id,id)
);
-- Mutable usage is separate from shared authorization rows: no lock upgrades.
CREATE TABLE codevium.project_usage (
 project_id text PRIMARY KEY REFERENCES codevium.projects(id),
 limit_bytes bigint NOT NULL CHECK(limit_bytes>0),
 used_bytes bigint NOT NULL DEFAULT 0 CHECK(used_bytes>=0),
 reserved_bytes bigint NOT NULL DEFAULT 0 CHECK(reserved_bytes>=0),
 CHECK(used_bytes+reserved_bytes<=limit_bytes)
);
CREATE TABLE codevium.blobs (
 project_id text REFERENCES codevium.projects(id), id text CHECK(id ~ '^[0-9a-f]{64}$'),
 body bytea NOT NULL CHECK(octet_length(body)<=33554432),
 byte_length integer NOT NULL CHECK(byte_length=octet_length(body)),
 PRIMARY KEY(project_id,id)
);
CREATE TABLE codevium.trees (
 project_id text REFERENCES codevium.projects(id), id text CHECK(id ~ '^[0-9a-f]{64}$'),
 body bytea NOT NULL CHECK(octet_length(body)<=1048576), PRIMARY KEY(project_id,id)
);
CREATE TABLE codevium.tree_entries (
 project_id text, tree_id text, path text CHECK(octet_length(path) BETWEEN 1 AND 255),
 kind text NOT NULL CHECK(kind IN ('file','directory','symlink')), mode integer NOT NULL,
 blob_id text, PRIMARY KEY(project_id,tree_id,path),
 FOREIGN KEY(project_id,tree_id) REFERENCES codevium.trees(project_id,id),
 FOREIGN KEY(project_id,blob_id) REFERENCES codevium.blobs(project_id,id),
 CHECK((kind='directory' AND blob_id IS NULL AND mode=493) OR
       (kind='file' AND blob_id IS NOT NULL AND mode IN (420,493)) OR
       (kind='symlink' AND blob_id IS NOT NULL AND mode=511))
);
CREATE TABLE codevium.objectives (
 project_id text REFERENCES codevium.projects(id), id text,
 version bigint NOT NULL CHECK(version>0), state text NOT NULL CHECK(state IN
 ('proposed','ready','running','validating','deploying','observing','reconciling','blocked','cancelling','complete','cancelled')),
 charter_id text NOT NULL, accepted_id text,
 budget_limit bigint NOT NULL CHECK(budget_limit>=0), spent bigint NOT NULL DEFAULT 0 CHECK(spent>=0),
 reserved bigint NOT NULL DEFAULT 0 CHECK(reserved>=0), deadline timestamptz NOT NULL, block_reason text,
 PRIMARY KEY(project_id,id), CHECK(id ~ '^[0-9a-f]{32}$'), CHECK(spent+reserved<=budget_limit),
 FOREIGN KEY(project_id,charter_id) REFERENCES codevium.policies(project_id,id)
);
CREATE TABLE codevium.changes (
 project_id text, id text CHECK(id ~ '^[0-9a-f]{32}$'), objective_id text NOT NULL,
 intent text NOT NULL CHECK(octet_length(intent)<=8192), PRIMARY KEY(project_id,id),
 FOREIGN KEY(project_id,objective_id) REFERENCES codevium.objectives(project_id,id)
);
CREATE TABLE codevium.revisions (
 project_id text, id text CHECK(id ~ '^[0-9a-f]{64}$'), change_id text NOT NULL,
 tree_id text NOT NULL, parent_id text,
 body bytea NOT NULL CHECK(octet_length(body)<=1048576), PRIMARY KEY(project_id,id),
 FOREIGN KEY(project_id,change_id) REFERENCES codevium.changes(project_id,id),
 FOREIGN KEY(project_id,tree_id) REFERENCES codevium.trees(project_id,id),
 FOREIGN KEY(project_id,parent_id) REFERENCES codevium.revisions(project_id,id)
);
CREATE TABLE codevium.revision_dependencies (
 project_id text, revision_id text, dependency_id text,
 PRIMARY KEY(project_id,revision_id,dependency_id),
 FOREIGN KEY(project_id,revision_id) REFERENCES codevium.revisions(project_id,id),
 FOREIGN KEY(project_id,dependency_id) REFERENCES codevium.revisions(project_id,id),
 CHECK(revision_id<>dependency_id)
);
CREATE TABLE codevium.change_heads (
 project_id text, change_id text, revision_id text, version bigint NOT NULL CHECK(version>0),
 PRIMARY KEY(project_id,change_id),
 FOREIGN KEY(project_id,change_id) REFERENCES codevium.changes(project_id,id),
 FOREIGN KEY(project_id,revision_id) REFERENCES codevium.revisions(project_id,id)
);
CREATE TABLE codevium.compositions (
 project_id text, id text CHECK(id ~ '^[0-9a-f]{64}$'), objective_id text NOT NULL,
 base_revision text NOT NULL, tree_id text NOT NULL, body bytea NOT NULL CHECK(octet_length(body)<=1048576),
 PRIMARY KEY(project_id,id), FOREIGN KEY(project_id,objective_id) REFERENCES codevium.objectives(project_id,id),
 FOREIGN KEY(project_id,base_revision) REFERENCES codevium.revisions(project_id,id),
 FOREIGN KEY(project_id,tree_id) REFERENCES codevium.trees(project_id,id)
);
CREATE TABLE codevium.tasks (
 project_id text, id text CHECK(id ~ '^[0-9a-f]{32}$'), objective_id text NOT NULL, parent_id text,
 kind text NOT NULL CHECK(kind IN ('agent','build','validate','reconcile','cleanup')),
 state text NOT NULL CHECK(state IN ('ready','owned','waiting','blocked','complete','cancelled')),
 owner text REFERENCES codevium.principals(id), owner_epoch bigint NOT NULL CHECK(owner_epoch>=0),
 version bigint NOT NULL CHECK(version>0), lease_until timestamptz,
 source_revision text, checkpoint_id text, cancelled boolean NOT NULL DEFAULT false,
 attempts integer NOT NULL DEFAULT 0 CHECK(attempts BETWEEN 0 AND 3), block_reason text,
 PRIMARY KEY(project_id,id), FOREIGN KEY(project_id,objective_id) REFERENCES codevium.objectives(project_id,id),
 FOREIGN KEY(project_id,parent_id) REFERENCES codevium.tasks(project_id,id),
 FOREIGN KEY(project_id,source_revision) REFERENCES codevium.revisions(project_id,id),
 FOREIGN KEY(project_id,checkpoint_id) REFERENCES codevium.blobs(project_id,id),
 CHECK(state<>'owned' OR (owner IS NOT NULL AND lease_until IS NOT NULL AND owner_epoch>0))
);
-- One nontransactional ticket for ordering, never for authority/execution fencing.
CREATE SEQUENCE codevium.dispatch_ticket;
CREATE TABLE codevium.project_queue (
 project_id text PRIMARY KEY REFERENCES codevium.projects(id),
 ready integer NOT NULL DEFAULT 0 CHECK(ready BETWEEN 0 AND 100),
 active integer NOT NULL DEFAULT 0 CHECK(active>=0),
 active_limit integer NOT NULL CHECK(active_limit BETWEEN 1 AND 16),
 last_ticket bigint NOT NULL DEFAULT 0 CHECK(last_ticket>=0)
);
-- Independent free rows bound queue capacity without a global counter writer.
CREATE TABLE codevium.queue_slots (
 slot integer PRIMARY KEY CHECK(slot BETWEEN 0 AND 399), project_id text, task_id text,
 UNIQUE(project_id,task_id), FOREIGN KEY(project_id,task_id) REFERENCES codevium.tasks(project_id,id),
 CHECK((project_id IS NULL)=(task_id IS NULL))
);
INSERT INTO codevium.queue_slots(slot) SELECT generate_series(0,399);
-- Zero facilities are seeded. id is the canonical physical-host identity, never
-- a profile/attempt alias. Only separately admitted maintenance may register it.
CREATE TABLE codevium.worker_facilities (
 id text PRIMARY KEY CHECK(id ~ '^[0-9a-f]{64}$'),
 profile_id text NOT NULL CHECK(profile_id ~ '^[0-9a-f]{64}$'),
 project_id text REFERENCES codevium.projects(id), allocation_id text,
 CHECK((project_id IS NULL)=(allocation_id IS NULL)), UNIQUE(project_id,allocation_id)
);
CREATE TABLE codevium.worker_allocations (
 project_id text REFERENCES codevium.projects(id), id text CHECK(id ~ '^[0-9a-f]{32}$'),
 facility_id text NOT NULL REFERENCES codevium.worker_facilities(id),
 profile_id text NOT NULL CHECK(profile_id ~ '^[0-9a-f]{64}$'),
 task_id text NOT NULL, owner_epoch bigint NOT NULL CHECK(owner_epoch>0),
 job_digest text NOT NULL CHECK(job_digest ~ '^[0-9a-f]{64}$'),
 job_body bytea NOT NULL CHECK(octet_length(job_body)<=65536),
 state text NOT NULL CHECK(state IN ('reserved','build-starting','build-retired','test-starting','test-retired','complete','unknown')),
 version bigint NOT NULL CHECK(version BETWEEN 1 AND 16),
 result bytea NOT NULL CHECK(octet_length(result)<=65536),
 artifact_request_id text NOT NULL DEFAULT '' CHECK(artifact_request_id='' OR artifact_request_id ~ '^[0-9a-f]{32}$'),
 PRIMARY KEY(project_id,id), UNIQUE(project_id,task_id,owner_epoch), UNIQUE(project_id,job_digest),
 FOREIGN KEY(project_id,task_id) REFERENCES codevium.tasks(project_id,id)
);
ALTER TABLE codevium.worker_facilities ADD FOREIGN KEY(project_id,allocation_id) REFERENCES codevium.worker_allocations(project_id,id);
CREATE TABLE codevium.worker_transitions (
 project_id text, allocation_id text, version bigint CHECK(version BETWEEN 1 AND 16),
 state text NOT NULL CHECK(state IN ('reserved','build-starting','build-retired','test-starting','test-retired','complete','unknown')),
 body bytea NOT NULL CHECK(octet_length(body)<=65536),
 PRIMARY KEY(project_id,allocation_id,version),
 FOREIGN KEY(project_id,allocation_id) REFERENCES codevium.worker_allocations(project_id,id)
);
ALTER TABLE codevium.worker_allocations ADD FOREIGN KEY(project_id,id,version) REFERENCES codevium.worker_transitions(project_id,allocation_id,version) DEFERRABLE INITIALLY DEFERRED;
CREATE TABLE codevium.evidence (
 project_id text, id text CHECK(id ~ '^[0-9a-f]{64}$'), composition_id text NOT NULL,
 artifact_id text NOT NULL, issuer text NOT NULL REFERENCES codevium.principals(id),
 issuer_epoch bigint NOT NULL CHECK(issuer_epoch>0), policy_epoch bigint NOT NULL CHECK(policy_epoch>0), trust_epoch bigint NOT NULL CHECK(trust_epoch>0),
 issued timestamptz NOT NULL, expires timestamptz NOT NULL CHECK(expires>issued),
 payload bytea NOT NULL CHECK(octet_length(payload)<=1048576), signature bytea NOT NULL CHECK(octet_length(signature)=64),
 PRIMARY KEY(project_id,id), FOREIGN KEY(project_id,composition_id) REFERENCES codevium.compositions(project_id,id),
 FOREIGN KEY(project_id,artifact_id) REFERENCES codevium.blobs(project_id,id)
);
CREATE TABLE codevium.plans (
 project_id text, id text CHECK(id ~ '^[0-9a-f]{64}$'), objective_id text NOT NULL,
 body bytea NOT NULL CHECK(octet_length(body)<=1048576), policy_epoch bigint NOT NULL CHECK(policy_epoch>0),
 PRIMARY KEY(project_id,id), FOREIGN KEY(project_id,objective_id) REFERENCES codevium.objectives(project_id,id)
);
CREATE TABLE codevium.intent_batches (
 project_id text, id text CHECK(id ~ '^[0-9a-f]{32}$'), plan_id text NOT NULL,
 accepted_revision text NOT NULL, operation_count integer NOT NULL CHECK(operation_count BETWEEN 0 AND 1000),
 PRIMARY KEY(project_id,id), FOREIGN KEY(project_id,plan_id) REFERENCES codevium.plans(project_id,id),
 FOREIGN KEY(project_id,accepted_revision) REFERENCES codevium.revisions(project_id,id)
);
CREATE TABLE codevium.operations (
 project_id text, id text CHECK(id ~ '^[0-9a-f]{32}$'), batch_id text NOT NULL,
 task_id text, adapter_id text NOT NULL, logical_id text NOT NULL,
 action text NOT NULL CHECK(action IN ('create','update','replace','delete','import','observe')),
 params_digest text NOT NULL CHECK(params_digest ~ '^[0-9a-f]{64}$'), params bytea NOT NULL CHECK(octet_length(params)<=65536),
 state text NOT NULL CHECK(state IN ('intent','dispatched','unknown','observed','receipted','reconciled','blocked')),
 attempts integer NOT NULL DEFAULT 0 CHECK(attempts BETWEEN 0 AND 3),
 dispatch_incarnation text CHECK(dispatch_incarnation ~ '^[0-9a-f]{64}$'), dispatch_epoch bigint CHECK(dispatch_epoch>0), reserved_units bigint NOT NULL CHECK(reserved_units>=0),
 receipt bytea CHECK(octet_length(receipt)<=1048576), block_reason text,
 PRIMARY KEY(project_id,id), FOREIGN KEY(project_id,batch_id) REFERENCES codevium.intent_batches(project_id,id),
 FOREIGN KEY(project_id,task_id) REFERENCES codevium.tasks(project_id,id)
);
CREATE TABLE codevium.acceptances (
 project_id text, id text CHECK(id ~ '^[0-9a-f]{32}$'), objective_id text NOT NULL,
 revision_id text NOT NULL, evidence_id text NOT NULL, batch_id text NOT NULL,
 PRIMARY KEY(project_id,id), UNIQUE(project_id,batch_id),
 FOREIGN KEY(project_id,objective_id) REFERENCES codevium.objectives(project_id,id),
 FOREIGN KEY(project_id,revision_id) REFERENCES codevium.revisions(project_id,id),
 FOREIGN KEY(project_id,evidence_id) REFERENCES codevium.evidence(project_id,id),
 FOREIGN KEY(project_id,batch_id) REFERENCES codevium.intent_batches(project_id,id)
);
ALTER TABLE codevium.objectives ADD FOREIGN KEY(project_id,accepted_id) REFERENCES codevium.acceptances(project_id,id);
CREATE TABLE codevium.bindings (
 project_id text, objective_id text, adapter_id text, logical_id text,
 provider_id text, owner_tag text NOT NULL, observed_generation bigint NOT NULL,
 ready boolean NOT NULL, observation bytea NOT NULL CHECK(octet_length(observation)<=1048576),
 PRIMARY KEY(project_id,objective_id,adapter_id,logical_id),
 FOREIGN KEY(project_id,objective_id) REFERENCES codevium.objectives(project_id,id)
);
CREATE TABLE codevium.requests (
 project_id text REFERENCES codevium.projects(id), principal_id text REFERENCES codevium.principals(id),
 action text NOT NULL CHECK(octet_length(action) BETWEEN 1 AND 64),
 request_id text CHECK(request_id ~ '^[0-9a-f]{32}$'), body_digest text NOT NULL CHECK(body_digest ~ '^[0-9a-f]{64}$'),
 response bytea CHECK(octet_length(response)<=1048576), status integer CHECK(status BETWEEN 200 AND 599),
 created timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(project_id,principal_id,request_id), CHECK((response IS NULL)=(status IS NULL))
);
CREATE TABLE codevium.events (
 project_id text REFERENCES codevium.projects(id), sequence bigint GENERATED ALWAYS AS IDENTITY,
 kind text NOT NULL, body bytea NOT NULL CHECK(octet_length(body)<=16384),
 created timestamptz NOT NULL DEFAULT clock_timestamp(), PRIMARY KEY(project_id,sequence)
);
CREATE INDEX tasks_ready ON codevium.tasks(project_id,kind,state,id);
CREATE INDEX memberships_actor ON codevium.memberships(principal_id,project_id);
CREATE INDEX queue_turn ON codevium.project_queue(last_ticket,project_id) WHERE ready>0;

CREATE FUNCTION codevium.actor() RETURNS text LANGUAGE sql STABLE SET search_path=pg_catalog
 AS $$ SELECT NULLIF(current_setting('codevium.actor',true),'') $$;
CREATE FUNCTION codevium.scope() RETURNS text LANGUAGE sql STABLE SET search_path=pg_catalog
 AS $$ SELECT NULLIF(current_setting('codevium.project',true),'') $$;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA codevium FROM PUBLIC;
GRANT USAGE ON SCHEMA codevium,codevium_anchor TO codevium_api,codevium_worker,codevium_admin;
GRANT EXECUTE ON FUNCTION codevium.actor(),codevium.scope() TO codevium_api,codevium_worker,codevium_admin;
GRANT SELECT ON codevium_anchor.runtime TO codevium_api,codevium_worker;
GRANT UPDATE(lock_pad) ON codevium_anchor.runtime TO codevium_api,codevium_worker;
GRANT SELECT,INSERT,UPDATE ON codevium_anchor.runtime TO codevium_admin;
GRANT SELECT ON codevium.server_meta,codevium.trust_roots,codevium.principals,codevium.projects,codevium.memberships,codevium.project_keys,codevium.project_authority TO codevium_api,codevium_worker;
GRANT SELECT(epoch,digest,operation_id,signature) ON codevium.authority_snapshots TO codevium_api,codevium_worker;
GRANT UPDATE(lock_pad) ON codevium.server_meta,codevium.principals,codevium.memberships,codevium.project_authority TO codevium_api,codevium_worker;
GRANT SELECT,INSERT ON codevium.policies,codevium.blobs,codevium.trees,codevium.tree_entries,codevium.changes,codevium.revisions,codevium.revision_dependencies,codevium.compositions,codevium.evidence,codevium.plans,codevium.intent_batches,codevium.acceptances,codevium.events TO codevium_api,codevium_worker;
GRANT SELECT,INSERT,UPDATE ON codevium.objectives,codevium.change_heads,codevium.tasks,codevium.project_queue,codevium.queue_slots,codevium.operations,codevium.bindings,codevium.requests TO codevium_api,codevium_worker;
GRANT SELECT ON codevium.project_usage TO codevium_api,codevium_worker;
GRANT UPDATE(used_bytes,reserved_bytes) ON codevium.project_usage TO codevium_api,codevium_worker;
GRANT SELECT ON codevium.worker_facilities,codevium.worker_allocations,codevium.worker_transitions TO codevium_worker;
GRANT UPDATE(project_id,allocation_id) ON codevium.worker_facilities TO codevium_worker;
GRANT INSERT ON codevium.worker_allocations,codevium.worker_transitions TO codevium_worker;
GRANT UPDATE(state,version,result,artifact_request_id) ON codevium.worker_allocations TO codevium_worker;
GRANT USAGE ON ALL SEQUENCES IN SCHEMA codevium TO codevium_api,codevium_worker;
GRANT SELECT,INSERT,UPDATE ON ALL TABLES IN SCHEMA codevium TO codevium_admin;
GRANT USAGE ON ALL SEQUENCES IN SCHEMA codevium TO codevium_admin;

DO $$ DECLARE t text; BEGIN
 FOR t IN SELECT tablename FROM pg_tables WHERE schemaname='codevium' LOOP
  EXECUTE format('ALTER TABLE codevium.%I ENABLE ROW LEVEL SECURITY',t);
  EXECUTE format('ALTER TABLE codevium.%I FORCE ROW LEVEL SECURITY',t);
  EXECUTE format('CREATE POLICY admin_scope ON codevium.%I TO codevium_admin USING(true) WITH CHECK(true)',t);
 END LOOP;
 FOR t IN SELECT tablename FROM pg_tables WHERE schemaname='codevium' AND tablename NOT IN
 ('server_meta','authority_snapshots','trust_roots','principals','security_operations','projects','memberships','project_queue','queue_slots','requests','worker_facilities','worker_allocations','worker_transitions') LOOP
  EXECUTE format('CREATE POLICY project_scope ON codevium.%I TO codevium_api,codevium_worker USING(project_id=codevium.scope()) WITH CHECK(project_id=codevium.scope())',t);
 END LOOP;
END $$;
CREATE POLICY current_actor ON codevium.principals TO codevium_api,codevium_worker
 USING(id=codevium.actor()) WITH CHECK(id=codevium.actor());
CREATE POLICY own_membership ON codevium.memberships TO codevium_api,codevium_worker
 USING(principal_id=codevium.actor()) WITH CHECK(principal_id=codevium.actor() AND project_id=codevium.scope());
CREATE POLICY authorized_projects ON codevium.projects TO codevium_api,codevium_worker
 USING(EXISTS(SELECT 1 FROM codevium.memberships m WHERE m.project_id=id AND m.principal_id=codevium.actor() AND NOT m.revoked));
-- Bounded discovery can read the current charter for its own discoverable
-- memberships, never an unrestricted tenant scope or another member's grants.
CREATE POLICY discovery_authority ON codevium.project_authority FOR SELECT TO codevium_api,codevium_worker
 USING(EXISTS(SELECT 1 FROM codevium.memberships m WHERE m.project_id=project_authority.project_id AND m.principal_id=codevium.actor() AND NOT m.revoked AND 'project:discover'=ANY(m.actions)));
CREATE POLICY discovery_charter ON codevium.policies FOR SELECT TO codevium_api,codevium_worker
 USING(EXISTS(SELECT 1 FROM codevium.project_authority pa JOIN codevium.memberships m ON m.project_id=pa.project_id WHERE pa.project_id=policies.project_id AND pa.charter_id=policies.id AND m.principal_id=codevium.actor() AND NOT m.revoked AND 'project:discover'=ANY(m.actions)));
CREATE POLICY authority_status ON codevium.server_meta TO codevium_api,codevium_worker USING(true) WITH CHECK(true);
CREATE POLICY snapshot_status ON codevium.authority_snapshots TO codevium_api,codevium_worker USING(true);
CREATE POLICY public_roots ON codevium.trust_roots TO codevium_api,codevium_worker USING(true);
CREATE POLICY own_receipts ON codevium.requests TO codevium_api,codevium_worker
 USING(project_id=codevium.scope() AND principal_id=codevium.actor())
 WITH CHECK(project_id=codevium.scope() AND principal_id=codevium.actor());
CREATE POLICY eligible_projects ON codevium.project_queue TO codevium_api,codevium_worker
 USING(EXISTS(SELECT 1 FROM codevium.memberships m WHERE m.project_id=project_queue.project_id AND m.principal_id=codevium.actor() AND NOT m.revoked))
 WITH CHECK(project_id=codevium.scope());
CREATE POLICY queue_capacity ON codevium.queue_slots TO codevium_api,codevium_worker
 USING(project_id IS NULL OR project_id=codevium.scope())
 WITH CHECK(project_id IS NULL OR project_id=codevium.scope());
CREATE POLICY worker_capacity ON codevium.worker_facilities TO codevium_worker
 USING(project_id IS NULL OR project_id=codevium.scope())
 WITH CHECK(project_id IS NULL OR project_id=codevium.scope());
CREATE POLICY own_worker_allocation ON codevium.worker_allocations TO codevium_worker
 USING(project_id=codevium.scope()) WITH CHECK(project_id=codevium.scope());
CREATE POLICY own_worker_transition ON codevium.worker_transitions TO codevium_worker
 USING(project_id=codevium.scope()) WITH CHECK(project_id=codevium.scope());
-- Completed receipts cannot be changed; a reservation cannot survive COMMIT.
CREATE FUNCTION codevium.receipt_complete() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
 IF EXISTS(SELECT 1 FROM codevium.requests WHERE project_id=NEW.project_id AND principal_id=NEW.principal_id AND request_id=NEW.request_id AND response IS NULL) THEN
  RAISE EXCEPTION 'incomplete-receipt' USING ERRCODE='23514';
 END IF;
 RETURN NULL;
END $$;
CREATE CONSTRAINT TRIGGER receipt_commit AFTER INSERT OR UPDATE ON codevium.requests
 DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION codevium.receipt_complete();
CREATE FUNCTION codevium.immutable() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN RAISE EXCEPTION 'immutable-object' USING ERRCODE='23514'; END $$;
CREATE FUNCTION codevium.immutable_receipt() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
 IF OLD.response IS NOT NULL THEN RAISE EXCEPTION 'immutable-receipt' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER immutable_receipt BEFORE UPDATE OR DELETE ON codevium.requests FOR EACH ROW EXECUTE FUNCTION codevium.immutable_receipt();
CREATE TRIGGER immutable_security_receipt BEFORE UPDATE OR DELETE ON codevium.security_operations FOR EACH ROW EXECUTE FUNCTION codevium.immutable_receipt();
DO $$ DECLARE t text; BEGIN
 FOREACH t IN ARRAY ARRAY['authority_snapshots','policies','blobs','trees','tree_entries','changes','revisions','revision_dependencies','compositions','evidence','plans','intent_batches','acceptances','events','worker_transitions'] LOOP
  EXECUTE format('CREATE TRIGGER immutable_object BEFORE UPDATE OR DELETE ON codevium.%I FOR EACH ROW EXECUTE FUNCTION codevium.immutable()',t);
 END LOOP;
END $$;
CREATE FUNCTION codevium.worker_identity() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
 IF TG_OP='DELETE' THEN RAISE EXCEPTION 'retained-worker-allocation' USING ERRCODE='23514'; END IF;
 IF TG_TABLE_NAME='worker_facilities' THEN
  IF OLD.project_id IS NOT NULL AND (NEW.id<>OLD.id OR NEW.profile_id<>OLD.profile_id) THEN
   RAISE EXCEPTION 'owned-worker-facility' USING ERRCODE='23514';
  END IF;
 ELSE
  IF (NEW.project_id,NEW.id,NEW.facility_id,NEW.profile_id,NEW.task_id,NEW.owner_epoch,NEW.job_digest,NEW.job_body)
    IS DISTINCT FROM (OLD.project_id,OLD.id,OLD.facility_id,OLD.profile_id,OLD.task_id,OLD.owner_epoch,OLD.job_digest,OLD.job_body)
    OR OLD.state='complete' OR NEW.version<>OLD.version+1 THEN
   RAISE EXCEPTION 'immutable-worker-identity' USING ERRCODE='23514';
  END IF;
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER worker_identity BEFORE UPDATE OR DELETE ON codevium.worker_allocations FOR EACH ROW EXECUTE FUNCTION codevium.worker_identity();
CREATE TRIGGER worker_identity BEFORE UPDATE OR DELETE ON codevium.worker_facilities FOR EACH ROW EXECUTE FUNCTION codevium.worker_identity();
REVOKE ALL ON FUNCTION codevium.worker_identity() FROM PUBLIC;
REVOKE ALL ON FUNCTION codevium.receipt_complete(),codevium.immutable(),codevium.immutable_receipt() FROM PUBLIC;

-- No durable half-promotion: the count and source/objective linkage are checked
-- at COMMIT, after acceptance and all intents have been inserted. Cryptographic
-- evidence and current causal/authority checks remain mandatory in Go.
CREATE FUNCTION codevium.sealed_batch() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $$
DECLARE candidate text; candidates text[]; p text;
BEGIN
 p:=NEW.project_id;
 IF TG_TABLE_NAME='intent_batches' THEN candidates:=ARRAY[NEW.id];
 ELSIF TG_TABLE_NAME='acceptances' THEN candidates:=ARRAY[NEW.batch_id];
 ELSE
  IF TG_OP='UPDATE' AND OLD.batch_id=NEW.batch_id AND OLD.project_id=NEW.project_id THEN RETURN NULL; END IF;
  candidates:=ARRAY[NEW.batch_id];
  IF TG_OP='UPDATE' THEN
   IF OLD.project_id<>NEW.project_id THEN RAISE EXCEPTION 'immutable-project' USING ERRCODE='23514'; END IF;
   candidates:=array_append(candidates,OLD.batch_id);
  END IF;
 END IF;
 FOREACH candidate IN ARRAY candidates LOOP
  IF NOT EXISTS(
   SELECT 1 FROM codevium.intent_batches b
   JOIN codevium.acceptances a ON a.project_id=b.project_id AND a.batch_id=b.id AND a.revision_id=b.accepted_revision
   JOIN codevium.plans plan ON plan.project_id=b.project_id AND plan.id=b.plan_id AND plan.objective_id=a.objective_id
   JOIN codevium.revisions r ON r.project_id=a.project_id AND r.id=a.revision_id
   JOIN codevium.changes c ON c.project_id=r.project_id AND c.id=r.change_id AND c.objective_id=a.objective_id
   JOIN codevium.evidence e ON e.project_id=a.project_id AND e.id=a.evidence_id
   JOIN codevium.compositions composition ON composition.project_id=e.project_id AND composition.id=e.composition_id
       AND composition.objective_id=a.objective_id AND composition.tree_id=r.tree_id
   WHERE b.project_id=p AND b.id=candidate AND b.operation_count=(SELECT count(*) FROM codevium.operations op WHERE op.project_id=p AND op.batch_id=candidate)
  ) THEN RAISE EXCEPTION 'unsealed-intent-batch' USING ERRCODE='23514'; END IF;
 END LOOP;
 RETURN NULL;
END $$;
CREATE CONSTRAINT TRIGGER sealed_batch AFTER INSERT ON codevium.intent_batches
 DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION codevium.sealed_batch();
CREATE CONSTRAINT TRIGGER accepted_batch AFTER INSERT ON codevium.acceptances
 DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION codevium.sealed_batch();
CREATE CONSTRAINT TRIGGER counted_operations AFTER INSERT OR UPDATE ON codevium.operations
 DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION codevium.sealed_batch();
REVOKE ALL ON FUNCTION codevium.sealed_batch() FROM PUBLIC;
