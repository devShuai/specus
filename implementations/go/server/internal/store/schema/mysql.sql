CREATE TABLE IF NOT EXISTS specus_client_account (
  id BIGINT NOT NULL PRIMARY KEY,
  tenant_id VARCHAR(80) NOT NULL DEFAULT 'default',
  owner_username VARCHAR(80),
  client_name VARCHAR(120) NOT NULL,
  password_hash VARCHAR(64) NOT NULL,
  enabled TINYINT(1) NOT NULL,
  connection_rate_limit_per_minute INT NOT NULL,
  created_at VARCHAR(40) NOT NULL,
  updated_at VARCHAR(40) NOT NULL,
  UNIQUE KEY uq_client_account_name (client_name),
  KEY idx_specus_client_tenant (tenant_id),
  KEY idx_specus_client_owner (tenant_id, owner_username)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS specus_client_credential (
  id BIGINT NOT NULL PRIMARY KEY,
  tenant_id VARCHAR(80) NOT NULL,
  owner_username VARCHAR(80),
  api_key VARCHAR(120) NOT NULL,
  secret_hash VARCHAR(64) NOT NULL,
  enabled TINYINT(1) NOT NULL,
  max_online_instances INT NOT NULL,
  created_at VARCHAR(40) NOT NULL,
  updated_at VARCHAR(40) NOT NULL,
  UNIQUE KEY uk_client_credential_api_key (api_key),
  KEY idx_client_credential_tenant (tenant_id),
  KEY idx_client_credential_owner (tenant_id, owner_username)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS specus_client_auth_nonce (
  id VARCHAR(64) PRIMARY KEY,
  api_key_hash VARCHAR(64) NOT NULL,
  expires_at VARCHAR(40) NOT NULL,
  KEY idx_client_auth_nonce_expires (expires_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS specus_websocket_ticket (
  token_hash VARCHAR(64) NOT NULL PRIMARY KEY,
  scope VARCHAR(40) NOT NULL,
  attributes_json LONGTEXT NOT NULL,
  username VARCHAR(80),
  tenant_id VARCHAR(80),
  is_admin TINYINT(1) NOT NULL DEFAULT 0,
  room_id VARCHAR(120),
  room_key VARCHAR(80),
  room_role VARCHAR(16),
  peer_id VARCHAR(120),
  display_name VARCHAR(120),
  shared_room TINYINT(1) NOT NULL DEFAULT 0,
  remote_address_hash VARCHAR(64) NOT NULL,
  created_at VARCHAR(40) NOT NULL,
  expires_at VARCHAR(40) NOT NULL,
  KEY idx_websocket_ticket_expiry (expires_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS specus_client_identity (
  id BIGINT NOT NULL PRIMARY KEY,
  tenant_id VARCHAR(80) NOT NULL,
  credential_id BIGINT NOT NULL,
  client_id BIGINT NOT NULL,
  client_name VARCHAR(120) NOT NULL,
  machine_fingerprint VARCHAR(160) NOT NULL,
  os_user VARCHAR(120) NOT NULL,
  hostname VARCHAR(160),
  first_seen_at VARCHAR(40) NOT NULL,
  last_seen_at VARCHAR(40) NOT NULL,
  UNIQUE KEY uk_client_identity_machine_user (credential_id, machine_fingerprint, os_user),
  KEY idx_client_identity_tenant (tenant_id),
  KEY idx_client_identity_client (client_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS specus_client_session (
  id BIGINT NOT NULL PRIMARY KEY,
  tenant_id VARCHAR(80) NOT NULL,
  credential_id BIGINT NOT NULL,
  identity_id BIGINT NOT NULL,
  client_id BIGINT NOT NULL,
  client_name VARCHAR(120) NOT NULL,
  token_hash VARCHAR(64) NOT NULL,
  status VARCHAR(40) NOT NULL,
  machine_fingerprint VARCHAR(160) NOT NULL,
  os_user VARCHAR(120) NOT NULL,
  hostname VARCHAR(160),
  os_name VARCHAR(120),
  os_version VARCHAR(80),
  os_arch VARCHAR(60),
  client_version VARCHAR(80),
  java_version VARCHAR(80),
  local_addresses VARCHAR(2000),
  message_send_capable TINYINT(1) NOT NULL DEFAULT 0,
  message_receive_capable TINYINT(1) NOT NULL DEFAULT 0,
  message_attachments_capable TINYINT(1) NOT NULL DEFAULT 0,
  message_media_preview_capable TINYINT(1) NOT NULL DEFAULT 0,
  message_max_attachment_bytes BIGINT NOT NULL DEFAULT 0,
  peer_service_discovery_version INT NOT NULL DEFAULT 0,
  peer_service_applications VARCHAR(160),
  client_egress_version INT NOT NULL DEFAULT 0,
  client_egress_domain_targets TINYINT(1) NOT NULL DEFAULT 0,
  client_egress_ipv6_targets TINYINT(1) NOT NULL DEFAULT 0,
  http_login_at VARCHAR(40) NOT NULL,
  netty_connected_at VARCHAR(40),
  disconnected_at VARCHAR(40),
  expires_at VARCHAR(40) NOT NULL,
  channel_id VARCHAR(160),
  remote_address VARCHAR(255),
  UNIQUE KEY uk_client_session_token (token_hash),
  KEY idx_client_session_token (token_hash),
  KEY idx_client_session_credential_status (credential_id, status),
  KEY idx_client_session_machine_status (credential_id, machine_fingerprint, os_user, status),
  KEY idx_client_session_client_status (client_id, status)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS specus_management_user (
  username VARCHAR(80) NOT NULL PRIMARY KEY,
  login_name VARCHAR(80) NULL,
  login_name_normalized VARCHAR(80) NULL,
  tenant_id VARCHAR(80) NOT NULL,
  password_hash VARCHAR(64) NOT NULL,
  oidc_issuer VARCHAR(255) NULL,
  oidc_subject VARCHAR(255) NULL,
  oidc_identity_key VARCHAR(64) NULL,
  role VARCHAR(20) NOT NULL,
  enabled TINYINT(1) NOT NULL,
  created_at VARCHAR(40) NOT NULL,
  updated_at VARCHAR(40) NOT NULL,
  KEY idx_management_user_tenant (tenant_id),
  KEY idx_management_user_role (role),
  UNIQUE KEY uq_management_user_oidc_identity_key (oidc_identity_key)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS specus_management_user_email (
  username VARCHAR(80) NOT NULL PRIMARY KEY,
  email VARCHAR(254) NOT NULL UNIQUE,
  verified_at VARCHAR(40) NOT NULL,
  created_at VARCHAR(40) NOT NULL,
  updated_at VARCHAR(40) NOT NULL,
  KEY idx_management_user_email_verified (verified_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS specus_management_registration_challenge (
  registration_id VARCHAR(64) NOT NULL PRIMARY KEY,
  username VARCHAR(80) NOT NULL,
  email VARCHAR(254) NOT NULL,
  password_hash VARCHAR(64) NOT NULL,
  code_hash VARCHAR(64) NOT NULL,
  attempts_remaining INT NOT NULL,
  expires_at VARCHAR(40) NOT NULL,
  resend_available_at VARCHAR(40) NOT NULL,
  created_at VARCHAR(40) NOT NULL,
  updated_at VARCHAR(40) NOT NULL,
  KEY idx_registration_challenge_username (username),
  KEY idx_registration_challenge_email (email),
	UNIQUE KEY uq_registration_challenge_username (username),
	UNIQUE KEY uq_registration_challenge_email (email),
  KEY idx_registration_challenge_expiry (expires_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS client_download_link (
  id BIGINT NOT NULL PRIMARY KEY,
  implementation VARCHAR(32) NOT NULL,
  platform VARCHAR(32) NOT NULL,
  arch VARCHAR(32) NOT NULL,
  version VARCHAR(32),
  display_name VARCHAR(120) NOT NULL,
  download_url VARCHAR(1024) NOT NULL,
  description VARCHAR(512),
  sha256 VARCHAR(64) NOT NULL DEFAULT '',
  file_size BIGINT NOT NULL DEFAULT 0,
  is_latest TINYINT(1) NOT NULL DEFAULT 0,
  latest_slot VARCHAR(160),
  changelog_url VARCHAR(1024),
  min_supported_version VARCHAR(32),
  display_order INT NOT NULL DEFAULT 0,
  enabled TINYINT(1) NOT NULL DEFAULT 1,
  created_at VARCHAR(40) NOT NULL,
  updated_at VARCHAR(40) NOT NULL,
  KEY idx_client_download_impl (implementation),
  KEY idx_client_download_order (display_order)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS transfer_attachment (
  id BIGINT NOT NULL PRIMARY KEY,
  tenant_id VARCHAR(80),
  scope VARCHAR(40) NOT NULL,
  room_id VARCHAR(120),
  room_token_hash VARCHAR(64),
  public_transfer_room_id BIGINT,
  owner_username VARCHAR(80),
  target_client_id BIGINT,
  object_key VARCHAR(512) NOT NULL,
  file_name VARCHAR(255) NOT NULL,
  mime_type VARCHAR(120) NOT NULL,
  size_bytes BIGINT NOT NULL,
  sha256 VARCHAR(64),
  status VARCHAR(24) NOT NULL,
  created_at VARCHAR(40) NOT NULL,
  updated_at VARCHAR(40) NOT NULL,
  upload_expires_at VARCHAR(40) NOT NULL,
  expires_at VARCHAR(40) NOT NULL,
  uploaded_at VARCHAR(40),
  UNIQUE KEY uk_transfer_attachment_object_key (object_key),
  KEY idx_transfer_attachment_tenant (tenant_id, scope, id),
  KEY idx_transfer_attachment_room (scope, room_id, id),
  KEY idx_transfer_attachment_owner_status (tenant_id, owner_username, status, expires_at),
  KEY idx_transfer_attachment_expires (expires_at, status)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS transfer_attachment_download_usage (
  id BIGINT NOT NULL PRIMARY KEY,
  tenant_id VARCHAR(80) NOT NULL,
  username VARCHAR(80) NOT NULL,
  attachment_id BIGINT NOT NULL,
  size_bytes BIGINT NOT NULL,
  usage_month VARCHAR(7) NOT NULL,
  created_at VARCHAR(40) NOT NULL,
  KEY idx_attachment_download_usage_account_month (tenant_id, username, usage_month),
  KEY idx_attachment_download_usage_attachment (attachment_id, created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS transfer_attachment_download_grant (
  id BIGINT NOT NULL PRIMARY KEY,
  token_hash VARCHAR(64) NOT NULL,
  tenant_id VARCHAR(80) NOT NULL,
  username VARCHAR(120) NOT NULL,
  attachment_id BIGINT NOT NULL,
  created_at VARCHAR(64) NOT NULL,
  expires_at VARCHAR(64) NOT NULL,
  consumed_at VARCHAR(64),
  UNIQUE KEY uk_attachment_download_grant_token (token_hash),
  KEY idx_attachment_download_grant_attachment (attachment_id, created_at),
  KEY idx_attachment_download_grant_expiry (expires_at, consumed_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS specus_connection_record (
  id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
  tenant_id VARCHAR(80),
  client_id BIGINT,
  client_name VARCHAR(120) NOT NULL,
  channel_id VARCHAR(160),
  remote_address VARCHAR(255),
  connected_at VARCHAR(40) NOT NULL,
  disconnected_at VARCHAR(40),
  success TINYINT(1) NOT NULL,
  failure_reason VARCHAR(255),
  disconnect_reason VARCHAR(40),
  KEY idx_specus_connection_tenant (tenant_id),
  KEY idx_specus_connection_client_time (client_id, connected_at),
  KEY idx_specus_connection_connected_at (connected_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS specus_mapping (
  id BIGINT NOT NULL PRIMARY KEY,
  tenant_id VARCHAR(80) NOT NULL,
  client_id BIGINT NOT NULL,
  client_name VARCHAR(120) NOT NULL,
  listen_port INT NOT NULL,
  target_address VARCHAR(255) NOT NULL,
  target_port INT NOT NULL,
  enabled TINYINT(1) NOT NULL,
  detail_capture_enabled TINYINT(1) NOT NULL DEFAULT 0,
  created_at VARCHAR(40) NOT NULL,
  updated_at VARCHAR(40) NOT NULL,
  UNIQUE KEY uq_specus_mapping_listen_port (listen_port),
  KEY idx_specus_mapping_client_id (client_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS http_route_mapping (
  id BIGINT NOT NULL PRIMARY KEY,
  tenant_id VARCHAR(80) NOT NULL,
  client_id BIGINT NOT NULL,
  client_name VARCHAR(120) NOT NULL,
  route VARCHAR(60) NOT NULL,
  target_base_url VARCHAR(512) NOT NULL,
  enabled TINYINT(1) NOT NULL,
  detail_capture_enabled TINYINT(1) NOT NULL DEFAULT 0,
  media_capture_enabled TINYINT(1) NOT NULL DEFAULT 0,
  path_rewrite_enabled TINYINT(1) NOT NULL DEFAULT 0,
  auth_enabled TINYINT(1) NOT NULL DEFAULT 0,
  auth_username VARCHAR(120) NOT NULL DEFAULT '',
  auth_password_hash VARCHAR(64) NOT NULL DEFAULT '',
  created_at VARCHAR(40) NOT NULL,
  updated_at VARCHAR(40) NOT NULL,
  UNIQUE KEY uq_http_route_client_route (client_id, route),
  KEY idx_http_route_client_id (client_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS specus_http_media_capture (
  id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
  tenant_id VARCHAR(80) NOT NULL,
  client_id BIGINT NOT NULL,
  client_name VARCHAR(120) NOT NULL,
  route VARCHAR(128) NOT NULL,
  resource_id BIGINT,
  source_url VARCHAR(3072) NOT NULL,
  resource_key VARCHAR(64) NOT NULL,
  deduplication_key VARCHAR(64),
  method VARCHAR(16) NOT NULL,
  status_code INT NOT NULL,
  content_type VARCHAR(255),
  content_encoding VARCHAR(128),
  media_kind VARCHAR(32) NOT NULL,
  entity_tag VARCHAR(512),
  last_modified VARCHAR(128),
  content_range_start BIGINT,
  content_range_end BIGINT,
  total_bytes BIGINT,
  captured_bytes BIGINT NOT NULL,
  segment_sequence BIGINT,
  initialization_segment TINYINT(1) NOT NULL DEFAULT 0,
  live_stream TINYINT(1) NOT NULL DEFAULT 0,
  object_key VARCHAR(1024) NOT NULL,
  upload_id VARCHAR(1024),
  object_etag VARCHAR(512),
  state VARCHAR(24) NOT NULL,
  failure_reason VARCHAR(2048),
  response_headers LONGTEXT,
  captured_at VARCHAR(40) NOT NULL,
  completed_at VARCHAR(40),
  expires_at VARCHAR(40) NOT NULL,
  UNIQUE KEY uk_http_media_deduplication (deduplication_key),
  KEY idx_http_media_tenant_id (tenant_id, id),
  KEY idx_http_media_tenant_client_id (tenant_id, client_id, id),
  KEY idx_http_media_resource (tenant_id, resource_key, id),
  KEY idx_http_media_source (tenant_id, client_id, route, id),
  KEY idx_http_media_expiry (state, expires_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS specus_http_media_reference (
  id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
  tenant_id VARCHAR(80) NOT NULL,
  manifest_capture_id BIGINT NOT NULL,
  relation_type VARCHAR(24) NOT NULL,
  sequence_index BIGINT,
  original_uri VARCHAR(2048) NOT NULL,
  resolved_source_url VARCHAR(3072) NOT NULL,
  created_at VARCHAR(40) NOT NULL,
  KEY idx_http_media_ref_manifest (tenant_id, manifest_capture_id, sequence_index),
  KEY idx_http_media_ref_source (tenant_id, manifest_capture_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS specus_traffic_usage (
  id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
  tenant_id VARCHAR(80),
  client_id BIGINT NOT NULL,
  client_name VARCHAR(120) NOT NULL,
  usage_date VARCHAR(10) NOT NULL,
  upload_bytes BIGINT NOT NULL,
  download_bytes BIGINT NOT NULL,
  updated_at VARCHAR(40) NOT NULL,
  UNIQUE KEY uq_traffic_client_date (client_id, usage_date),
  KEY idx_specus_traffic_tenant (tenant_id),
  KEY idx_traffic_client_id (client_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS specus_resource_traffic_usage (
  id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
  tenant_id VARCHAR(80) NOT NULL,
  client_id BIGINT NOT NULL,
  client_name VARCHAR(120) NOT NULL,
  resource_type VARCHAR(32) NOT NULL,
  resource_key VARCHAR(128) NOT NULL,
  resource_id BIGINT,
  resource_name VARCHAR(255) NOT NULL,
  usage_date VARCHAR(10) NOT NULL,
  upload_bytes BIGINT NOT NULL,
  download_bytes BIGINT NOT NULL,
  updated_at VARCHAR(40) NOT NULL,
  UNIQUE KEY uk_resource_traffic_resource_date (tenant_id, client_id, resource_type, resource_key, usage_date),
  KEY idx_resource_traffic_tenant (tenant_id),
  KEY idx_resource_traffic_client (client_id),
  KEY idx_resource_traffic_type (resource_type),
  KEY idx_resource_traffic_date (usage_date)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS specus_http_traffic_exchange (
  id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
  tenant_id VARCHAR(80) NOT NULL,
  client_id BIGINT NOT NULL,
  client_name VARCHAR(120) NOT NULL,
  route VARCHAR(128) NOT NULL,
  resource_id BIGINT,
  resource_name VARCHAR(255),
  method VARCHAR(16),
  relative_path TEXT,
  raw_query TEXT,
  status_code INT NOT NULL,
  success TINYINT(1) NOT NULL,
  error TEXT,
  remote_address VARCHAR(255),
  request_bytes BIGINT NOT NULL,
  response_bytes BIGINT NOT NULL,
  elapsed_ms BIGINT NOT NULL,
  request_content_type VARCHAR(255),
  response_content_type VARCHAR(255),
  response_body_type VARCHAR(32),
  request_headers TEXT,
  response_headers TEXT,
  request_preview_hex TEXT,
  request_preview_text LONGTEXT,
  response_preview_hex TEXT,
  response_preview_text LONGTEXT,
  request_body_data LONGBLOB,
  response_body_data LONGBLOB,
  request_truncated TINYINT(1) NOT NULL,
  response_truncated TINYINT(1) NOT NULL,
  captured_at VARCHAR(40) NOT NULL,
  KEY idx_http_traffic_tenant (tenant_id),
  KEY idx_http_traffic_client (client_id),
  KEY idx_http_traffic_route (route),
  KEY idx_http_traffic_body_type (response_body_type),
  KEY idx_http_traffic_captured_at (captured_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS specus_tcp_traffic_frame (
  id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
  tenant_id VARCHAR(80) NOT NULL,
  client_id BIGINT NOT NULL,
  client_name VARCHAR(120) NOT NULL,
  listen_port INT NOT NULL,
  resource_id BIGINT,
  resource_name VARCHAR(255),
  channel_id VARCHAR(120) NOT NULL,
  frame_direction VARCHAR(32) NOT NULL,
  remote_address VARCHAR(255),
  source_address VARCHAR(255),
  source_port INT,
  destination_address VARCHAR(255),
  destination_port INT,
  stream_offset BIGINT NOT NULL,
  stream_end_offset BIGINT NOT NULL,
  frame_index BIGINT NOT NULL,
  payload_bytes BIGINT NOT NULL,
  payload_data LONGBLOB NOT NULL,
  payload_preview_hex VARCHAR(4096),
  payload_preview_text VARCHAR(4096),
  truncated TINYINT(1) NOT NULL,
  frame_time VARCHAR(40) NOT NULL,
  KEY idx_tcp_traffic_tenant (tenant_id),
  KEY idx_tcp_traffic_client (client_id),
  KEY idx_tcp_traffic_listen_port (listen_port),
  KEY idx_tcp_traffic_channel (channel_id),
  KEY idx_tcp_traffic_stream (tenant_id, channel_id, frame_direction, stream_offset),
  KEY idx_tcp_traffic_frame_time (frame_time)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS peer_mesh_device (
  id BIGINT NOT NULL PRIMARY KEY,
  tenant_id VARCHAR(80) NOT NULL,
  owner_username VARCHAR(80) NOT NULL,
  client_id BIGINT NOT NULL,
  client_name VARCHAR(120) NOT NULL,
  virtual_ip VARCHAR(64) NOT NULL,
  cidr VARCHAR(64) NOT NULL,
  public_key VARCHAR(256),
  nat_type VARCHAR(80),
  nat_mapping_behavior VARCHAR(80),
  nat_filtering_behavior VARCHAR(80),
  nat_behavior_discovery VARCHAR(40),
  last_endpoint VARCHAR(255),
  virtual_device_mode VARCHAR(80),
  virtual_device_name VARCHAR(80),
  virtual_device_status VARCHAR(80),
  virtual_device_error VARCHAR(512),
  virtual_device_updated_at VARCHAR(40),
  enabled TINYINT(1) NOT NULL DEFAULT 0,
  last_seen_at VARCHAR(40),
  created_at VARCHAR(40) NOT NULL,
  updated_at VARCHAR(40) NOT NULL,
  UNIQUE KEY uk_peer_mesh_device_client (tenant_id, client_id),
  UNIQUE KEY uk_peer_mesh_device_ip (tenant_id, virtual_ip),
  KEY idx_peer_mesh_device_owner (tenant_id, owner_username),
  KEY idx_peer_mesh_device_client_name (client_name)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS peer_mesh_acl (
  id BIGINT NOT NULL PRIMARY KEY,
  tenant_id VARCHAR(80) NOT NULL,
  owner_username VARCHAR(80) NOT NULL,
  source_client_id BIGINT NOT NULL,
  source_client_name VARCHAR(120) NOT NULL,
  target_client_id BIGINT NOT NULL,
  target_client_name VARCHAR(120) NOT NULL,
  allowed TINYINT(1) NOT NULL DEFAULT 1,
  direction VARCHAR(16) NOT NULL DEFAULT 'OUTBOUND',
  created_at VARCHAR(40) NOT NULL,
  updated_at VARCHAR(40) NOT NULL,
  UNIQUE KEY uk_peer_mesh_acl_pair (tenant_id, source_client_id, target_client_id),
  KEY idx_peer_mesh_acl_source (tenant_id, source_client_id),
  KEY idx_peer_mesh_acl_target (tenant_id, target_client_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS peer_mesh_session (
  id BIGINT NOT NULL PRIMARY KEY,
  tenant_id VARCHAR(80) NOT NULL,
  source_client_id BIGINT NOT NULL,
  source_client_name VARCHAR(120) NOT NULL,
  target_client_id BIGINT NOT NULL,
  target_client_name VARCHAR(120) NOT NULL,
  path_type VARCHAR(40) NOT NULL,
  status VARCHAR(40) NOT NULL,
  token_hash VARCHAR(64),
  started_at VARCHAR(40) NOT NULL,
  updated_at VARCHAR(40) NOT NULL,
  expires_at VARCHAR(40) NOT NULL,
  closed_at VARCHAR(40),
  rtt_millis BIGINT,
  local_endpoint VARCHAR(255),
  remote_endpoint VARCHAR(255),
  direct_bytes BIGINT NOT NULL DEFAULT 0,
  relay_bytes BIGINT NOT NULL DEFAULT 0,
  last_traffic_at VARCHAR(40),
  KEY idx_peer_mesh_session_tenant (tenant_id),
  KEY idx_peer_mesh_session_source (tenant_id, source_client_id),
  KEY idx_peer_mesh_session_target (tenant_id, target_client_id),
  KEY idx_peer_mesh_session_status (status)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS peer_mesh_service_sharing (
  tenant_id VARCHAR(80) NOT NULL,
  enabled TINYINT(1) NOT NULL DEFAULT 0,
  mdns_import_enabled TINYINT(1) NOT NULL DEFAULT 0,
  updated_by VARCHAR(80),
  updated_at VARCHAR(40) NOT NULL,
  PRIMARY KEY (tenant_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS peer_mesh_shared_service (
  id BIGINT NOT NULL PRIMARY KEY,
  tenant_id VARCHAR(80) NOT NULL,
  client_id BIGINT NOT NULL,
  client_name VARCHAR(120) NOT NULL,
  service_id VARCHAR(64) NOT NULL,
  name VARCHAR(80) NOT NULL,
  description VARCHAR(200),
  transport VARCHAR(16) NOT NULL,
  application VARCHAR(16) NOT NULL,
  target_host VARCHAR(64) NOT NULL,
  target_port INT NOT NULL,
  published_port INT NOT NULL,
  path VARCHAR(128),
  enabled TINYINT(1) NOT NULL DEFAULT 0,
  visibility VARCHAR(16) NOT NULL,
  allowed_client_ids VARCHAR(512),
  created_at VARCHAR(40) NOT NULL,
  updated_at VARCHAR(40) NOT NULL,
  UNIQUE KEY uk_peer_shared_service_id (tenant_id, client_id, service_id),
  KEY idx_peer_shared_service_tenant_client (tenant_id, client_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS specus_connection_stat (
  id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
  tenant_id VARCHAR(80) NOT NULL DEFAULT 'default',
  client_id BIGINT,
  client_name VARCHAR(120) NOT NULL,
  stat_month VARCHAR(7) NOT NULL,
  total_count BIGINT NOT NULL,
  success_count BIGINT NOT NULL,
  failure_count BIGINT NOT NULL,
  updated_at VARCHAR(40) NOT NULL,
  UNIQUE KEY uq_stat_client_month (tenant_id, client_name, stat_month),
  KEY idx_stat_tenant (tenant_id),
  KEY idx_stat_client_name (client_name)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Public transfer rooms (Batch 5, aligned with the Java management model).
CREATE TABLE IF NOT EXISTS public_transfer_room (
  id BIGINT NOT NULL PRIMARY KEY,
  room_name VARCHAR(120) NOT NULL,
  owner_token_hash VARCHAR(64) NOT NULL,
  created_by_peer_id VARCHAR(120) NOT NULL,
  created_at VARCHAR(40) NOT NULL,
  updated_at VARCHAR(40) NOT NULL,
  UNIQUE KEY uk_public_transfer_room_key (room_name, owner_token_hash),
  KEY idx_public_transfer_room_name (room_name)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS public_transfer_room_access (
  id BIGINT NOT NULL PRIMARY KEY,
  room_id BIGINT NOT NULL,
  token_hash VARCHAR(64) NOT NULL,
  role VARCHAR(16) NOT NULL,
  label VARCHAR(80) NOT NULL,
  created_at VARCHAR(40) NOT NULL,
  expires_at VARCHAR(40),
  revoked_at VARCHAR(40),
  UNIQUE KEY uk_public_transfer_access_token (token_hash),
  KEY idx_public_transfer_access_room (room_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS public_transfer_room_pairing_code (
  id BIGINT NOT NULL PRIMARY KEY,
  room_id BIGINT NOT NULL,
  code_hash VARCHAR(64) NOT NULL,
  role VARCHAR(16) NOT NULL,
  label VARCHAR(80) NOT NULL,
  created_at VARCHAR(40) NOT NULL,
  expires_at VARCHAR(40) NOT NULL,
  max_uses INT NOT NULL,
  used_count INT NOT NULL,
  revoked_at VARCHAR(40),
  UNIQUE KEY uk_public_transfer_pairing_code_hash (code_hash),
  KEY idx_public_transfer_pairing_room (room_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS public_transfer_diagram_version (
  id BIGINT NOT NULL PRIMARY KEY,
  room_id BIGINT NOT NULL,
  name VARCHAR(80) NOT NULL,
  author_peer_id VARCHAR(120) NOT NULL,
  snapshot_data LONGBLOB NOT NULL,
  size_bytes BIGINT NOT NULL,
  created_at VARCHAR(40) NOT NULL,
  KEY idx_public_transfer_version_room (room_id),
  KEY idx_public_transfer_version_created (created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS user_diagram_document (
  id BIGINT NOT NULL PRIMARY KEY,
  tenant_id VARCHAR(80) NOT NULL,
  owner_username VARCHAR(160) NOT NULL,
  name VARCHAR(120) NOT NULL,
  snapshot_data LONGBLOB NOT NULL,
  size_bytes BIGINT NOT NULL,
  revision BIGINT NOT NULL DEFAULT 0,
  created_at VARCHAR(40) NOT NULL,
  updated_at VARCHAR(40) NOT NULL,
  KEY idx_user_diagram_owner (tenant_id, owner_username),
  KEY idx_user_diagram_updated (updated_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS peer_mesh_egress_policy (
  id BIGINT NOT NULL PRIMARY KEY,
  tenant_id VARCHAR(80) NOT NULL,
  owner_username VARCHAR(80) NOT NULL,
  egress_client_id BIGINT NOT NULL,
  egress_client_name VARCHAR(120) NOT NULL,
  enabled TINYINT(1) NOT NULL DEFAULT 0,
  scope VARCHAR(16) NOT NULL DEFAULT 'PUBLIC',
  allowed_consumer_client_ids VARCHAR(512),
  destination_rules VARCHAR(4096),
  domain_rules VARCHAR(4096) NOT NULL DEFAULT '[]',
  max_concurrent_flows INT NOT NULL DEFAULT 256,
  max_flows_per_consumer INT NOT NULL DEFAULT 64,
  idle_timeout_seconds INT NOT NULL DEFAULT 60,
  created_at VARCHAR(40) NOT NULL,
  updated_at VARCHAR(40) NOT NULL,
  UNIQUE KEY uk_peer_egress_policy_client (tenant_id, egress_client_id),
  KEY idx_peer_egress_policy_enabled (tenant_id, enabled)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS peer_mesh_egress_activity (
  id BIGINT NOT NULL PRIMARY KEY,
  tenant_id VARCHAR(80) NOT NULL,
  egress_client_id BIGINT NOT NULL,
  egress_client_name VARCHAR(120) NOT NULL,
  session_id BIGINT NOT NULL DEFAULT 0,
  revision BIGINT NOT NULL DEFAULT 0,
  active_flows BIGINT NOT NULL DEFAULT 0,
  total_flows BIGINT NOT NULL DEFAULT 0,
  rejected_flows VARCHAR(1024),
  bytes_in BIGINT NOT NULL DEFAULT 0,
  bytes_out BIGINT NOT NULL DEFAULT 0,
  reported_at VARCHAR(40) NOT NULL,
  created_at VARCHAR(40) NOT NULL,
  updated_at VARCHAR(40) NOT NULL,
  UNIQUE KEY uk_peer_egress_activity_client (tenant_id, egress_client_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS peer_mesh_egress_switch (
  tenant_id VARCHAR(80) NOT NULL PRIMARY KEY,
  enabled TINYINT(1) NOT NULL DEFAULT 0,
  updated_by VARCHAR(80),
  updated_at VARCHAR(40) NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Service workbench: favourites and recently opened services per management identity. A row is
-- a reference (kind, object_id) and one epoch-millisecond time, nothing else.
CREATE TABLE IF NOT EXISTS management_workbench_item (
  tenant_id VARCHAR(80) NOT NULL,
  username VARCHAR(80) NOT NULL,
  list VARCHAR(16) NOT NULL,
  kind VARCHAR(32) NOT NULL,
  object_id BIGINT NOT NULL,
  at_ms BIGINT NOT NULL,
  PRIMARY KEY (tenant_id, username, list, kind, object_id),
  KEY idx_mwi_object (tenant_id, kind, object_id),
  KEY idx_mwi_list_at (list, at_ms)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Opt-in product metrics (protocol/spec/product-metrics.md): a per-tenant switch, per-account
-- onboarding progress kept only for the 14-day window, and two daily counter tables without any
-- user column. Times are epoch milliseconds, days are UTC YYYY-MM-DD text.
CREATE TABLE IF NOT EXISTS product_metrics_switch (
  tenant_id VARCHAR(80) NOT NULL PRIMARY KEY,
  enabled TINYINT(1) NOT NULL DEFAULT 0,
  updated_by VARCHAR(80),
  updated_at BIGINT,
  purged_at BIGINT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS product_metrics_onboarding_progress (
  tenant_id VARCHAR(80) NOT NULL,
  username VARCHAR(80) NOT NULL,
  started_at BIGINT NOT NULL,
  signed_in_at BIGINT,
  credential_created_at BIGINT,
  client_online_at BIGINT,
  PRIMARY KEY (tenant_id, username)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS product_metrics_onboarding_daily (
  tenant_id VARCHAR(80) NOT NULL,
  cohort_day VARCHAR(10) NOT NULL,
  reached_step VARCHAR(32) NOT NULL,
  duration_bucket VARCHAR(16) NOT NULL,
  users BIGINT NOT NULL,
  PRIMARY KEY (tenant_id, cohort_day, reached_step, duration_bucket)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS product_metrics_transfer_daily (
  tenant_id VARCHAR(80) NOT NULL,
  day VARCHAR(10) NOT NULL,
  mode VARCHAR(16) NOT NULL,
  path VARCHAR(16) NOT NULL,
  size_bucket VARCHAR(16) NOT NULL,
  attempt VARCHAR(32) NOT NULL,
  outcome VARCHAR(16) NOT NULL,
  count BIGINT NOT NULL,
  PRIMARY KEY (tenant_id, day, mode, path, size_bucket, attempt, outcome)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS http_share (
  share_id VARCHAR(16) NOT NULL PRIMARY KEY,
  tenant_id VARCHAR(80) NOT NULL,
  route_id BIGINT NOT NULL,
  token_sha256 VARCHAR(64) NOT NULL,
  access VARCHAR(8) NOT NULL,
  path_prefix VARCHAR(256) NOT NULL,
  label VARCHAR(255),
  created_by VARCHAR(120) NOT NULL,
  created_at BIGINT NOT NULL,
  expires_at BIGINT NOT NULL,
  revoked_at BIGINT,
  revoked_by VARCHAR(120),
  revoke_reason VARCHAR(40),
  expiry_recorded TINYINT NOT NULL DEFAULT 0,
  KEY idx_http_share_route (route_id),
  KEY idx_http_share_creator (tenant_id, created_by),
  KEY idx_http_share_expires (expires_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS http_access_audit (
  id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
  tenant_id VARCHAR(80) NOT NULL,
  occurred_at BIGINT NOT NULL,
  actor VARCHAR(120),
  action VARCHAR(40) NOT NULL,
  route_id BIGINT NOT NULL,
  share_id VARCHAR(16),
  detail_json VARCHAR(512) NOT NULL,
  KEY idx_http_access_audit_route (tenant_id, route_id, id),
  KEY idx_http_access_audit_at (occurred_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS client_owner_transfer_audit (
  id BIGINT NOT NULL PRIMARY KEY,
  tenant_id VARCHAR(80) NOT NULL,
  occurred_at VARCHAR(40) NOT NULL,
  actor VARCHAR(120) NOT NULL,
  scope VARCHAR(32) NOT NULL,
  path_id BIGINT NOT NULL,
  target_username VARCHAR(120) NOT NULL,
  credential_id BIGINT,
  detail_json LONGTEXT NOT NULL,
  KEY idx_owner_transfer_tenant_at (tenant_id, occurred_at, id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS client_owner_transfer_receipt (
  id VARCHAR(200) COLLATE utf8mb4_bin NOT NULL PRIMARY KEY,
  node_id VARCHAR(80) COLLATE utf8mb4_bin NOT NULL,
  event_id BIGINT NOT NULL,
  processed_at VARCHAR(40) NOT NULL,
  UNIQUE KEY uq_owner_transfer_receipt_node_event (node_id, event_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
