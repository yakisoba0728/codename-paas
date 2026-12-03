INSERT INTO codename.clusters (org_id,id,name,distribution)
VALUES ('00000000-0000-4000-8000-00000000000a','00000000-0000-4000-8000-0000000001c0','host-k3s','k3s');
INSERT INTO codename.targets (org_id,id,runtime,cluster_id)
VALUES ('00000000-0000-4000-8000-00000000000a','00000000-0000-4000-8000-0000000001c1','kubernetes','00000000-0000-4000-8000-0000000001c0');
INSERT INTO codename.agents (org_id,id,target_id,approved_roles,public_key_fingerprint,delivery_public_key,enrollment_generation,trust_generation,approved_at)
VALUES ('00000000-0000-4000-8000-00000000000a','00000000-0000-4000-8000-0000000001c2','00000000-0000-4000-8000-0000000001c1','{cluster-connector}',
    sha256(decode('KEY_HEX','hex')),decode('KEY_HEX','hex'),2,1,now());
INSERT INTO codename.agent_sealing_keys (org_id,agent_id,enrollment_generation,key_id,public_key)
VALUES ('00000000-0000-4000-8000-00000000000a','00000000-0000-4000-8000-0000000001c2',2,sha256(decode('KEY_HEX','hex')),decode('KEY_HEX','hex'));
INSERT INTO codename.cluster_bindings (org_id,project_id,environment_id,cluster_id,namespace,gateway_namespace,gateway_name,gateway_listener,verified_at)
VALUES ('00000000-0000-4000-8000-00000000000a','00000000-0000-4000-8000-0000000000a2','00000000-0000-4000-8000-0000000000a3',
    '00000000-0000-4000-8000-0000000001c0','WORKLOAD_NS','GATEWAY_NS','r3b-gateway','websecure',now());
INSERT INTO codename.registry_accounts (org_id,id,name,origin,repository)
VALUES ('00000000-0000-4000-8000-00000000000a','00000000-0000-4000-8000-0000000001c6','cluster-registry','https://docker.io','traefik/whoami');
INSERT INTO codename.applications (org_id,project_id,environment_id,id,name,spec_digest,spec,registry_id)
SELECT '00000000-0000-4000-8000-00000000000a','00000000-0000-4000-8000-0000000000a2','00000000-0000-4000-8000-0000000000a3',
    '00000000-0000-4000-8000-0000000001d0','cluster-web',sha256(convert_to(seeded.spec::text, 'UTF8')),seeded.spec,'00000000-0000-4000-8000-0000000001c6'
FROM (SELECT '{"source":{"image":"REPO:v1.11"},"services":{"web":{"type":"web","availability":"replicated","ports":[{"name":"http","port":80,"protocol":"http"}]}},"placements":[{"name":"primary","service":"web","groupRef":"00000000-0000-4000-8000-0000000001c3","replicas":1,"rollout":{"drainTimeout":4}}]}'::jsonb AS spec) AS seeded;
INSERT INTO codename.services (org_id,project_id,environment_id,application_id,id,name,availability,spec)
VALUES ('00000000-0000-4000-8000-00000000000a','00000000-0000-4000-8000-0000000000a2','00000000-0000-4000-8000-0000000000a3',
    '00000000-0000-4000-8000-0000000001d0','00000000-0000-4000-8000-0000000001c4','web','replicated',
    '{"type":"web","availability":"replicated","ports":[{"name":"http","port":80,"protocol":"http"}]}');
INSERT INTO codename.placement_groups (org_id,id,name,runtime)
VALUES ('00000000-0000-4000-8000-00000000000a','00000000-0000-4000-8000-0000000001c3','group-k','kubernetes');
INSERT INTO codename.placement_group_grants (org_id,project_id,environment_id,group_id)
VALUES ('00000000-0000-4000-8000-00000000000a','00000000-0000-4000-8000-0000000000a2','00000000-0000-4000-8000-0000000000a3','00000000-0000-4000-8000-0000000001c3');
INSERT INTO codename.placement_group_targets (org_id,group_id,target_id,runtime)
VALUES ('00000000-0000-4000-8000-00000000000a','00000000-0000-4000-8000-0000000001c3','00000000-0000-4000-8000-0000000001c1','kubernetes');
INSERT INTO codename.placements (org_id,project_id,environment_id,application_id,id,service_id,group_id,name,desired_replicas)
VALUES ('00000000-0000-4000-8000-00000000000a','00000000-0000-4000-8000-0000000000a2','00000000-0000-4000-8000-0000000000a3',
    '00000000-0000-4000-8000-0000000001d0','00000000-0000-4000-8000-0000000001c5','00000000-0000-4000-8000-0000000001c4',
    '00000000-0000-4000-8000-0000000001c3','primary',1);
INSERT INTO codename.artifact_submissions (org_id,project_id,environment_id,application_id,id,registry_id,digest,platforms)
VALUES ('00000000-0000-4000-8000-00000000000a','00000000-0000-4000-8000-0000000000a2','00000000-0000-4000-8000-0000000000a3',
    '00000000-0000-4000-8000-0000000001d0','00000000-0000-4000-8000-0000000001c7','00000000-0000-4000-8000-0000000001c6',decode('IMG_HEX','hex'),'{linux/amd64}');
