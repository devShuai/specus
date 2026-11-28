package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"
)

// InsertClientSession persists an HTTP-authenticated client runtime session.
func (db *DB) InsertClientSession(ctx context.Context, session ClientSession) error {
	query := db.rebind(`INSERT INTO specus_client_session
		(id, tenant_id, credential_id, identity_id, client_id, client_name, token_hash, status,
		 machine_fingerprint, os_user, hostname, os_name, os_version, os_arch, client_version,
		 java_version, local_addresses, message_send_capable, message_receive_capable,
		 message_attachments_capable, message_media_preview_capable, message_max_attachment_bytes,
		 peer_service_discovery_version, peer_service_applications, client_egress_version,
		 client_egress_domain_targets, client_egress_ipv6_targets, http_login_at, netty_connected_at, disconnected_at,
		 expires_at, channel_id, remote_address)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	_, err := db.sql.ExecContext(ctx, query,
		session.ID, defaultTenant(session.TenantID), session.CredentialID, session.IdentityID,
		session.ClientID, session.ClientName, session.TokenHash, session.Status,
		session.MachineFingerprint, session.OSUser, session.Hostname, session.OSName,
		session.OSVersion, session.OSArch, session.ClientVersion, session.JavaVersion,
		session.LocalAddresses, db.clientMessageCapabilityValue(session.MessageSendCapable),
		db.clientMessageCapabilityValue(session.MessageReceiveCapable),
		db.clientMessageCapabilityValue(session.MessageAttachmentsCapable),
		db.clientMessageCapabilityValue(session.MessageMediaPreviewCapable), session.MessageMaxAttachmentBytes,
		session.PeerServiceDiscoveryVersion, nullableSessionText(session.PeerServiceApplications),
		session.ClientEgressVersion, db.clientMessageCapabilityValue(session.ClientEgressDomainTargets),
		db.clientMessageCapabilityValue(session.ClientEgressIPv6Targets),
		formatTime(session.HTTPLoginAt), nullableTime(session.NettyConnectedAt),
		nullableTime(session.DisconnectedAt), formatTime(session.ExpiresAt), session.ChannelID,
		session.RemoteAddress)
	return err
}

// GetClientSession returns a runtime client session by id, or ErrNotFound.
func (db *DB) GetClientSession(ctx context.Context, id int64) (*ClientSession, error) {
	query := db.rebind(`SELECT id, tenant_id, credential_id, identity_id, client_id, client_name,
		token_hash, status, machine_fingerprint, os_user, hostname, os_name, os_version, os_arch,
		client_version, java_version, local_addresses, message_send_capable, message_receive_capable,
		message_attachments_capable, message_media_preview_capable, message_max_attachment_bytes,
		peer_service_discovery_version, peer_service_applications, client_egress_version,
		client_egress_domain_targets, client_egress_ipv6_targets, http_login_at, netty_connected_at,
		disconnected_at, expires_at, channel_id, remote_address
		FROM specus_client_session WHERE id = ?`)
	session, err := scanClientSession(db.sql.QueryRowContext(ctx, query, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &session, nil
}

// GetOnlineClientSession returns the newest NETTY_ONLINE session for a client.
func (db *DB) GetOnlineClientSession(ctx context.Context, tenantID string, clientID int64, status string) (*ClientSession, error) {
	query := db.rebind(`SELECT id, tenant_id, credential_id, identity_id, client_id, client_name,
		token_hash, status, machine_fingerprint, os_user, hostname, os_name, os_version, os_arch,
		client_version, java_version, local_addresses, message_send_capable, message_receive_capable,
		message_attachments_capable, message_media_preview_capable, message_max_attachment_bytes,
		peer_service_discovery_version, peer_service_applications, client_egress_version,
		client_egress_domain_targets, client_egress_ipv6_targets, http_login_at, netty_connected_at, disconnected_at, expires_at, channel_id, remote_address
		FROM specus_client_session
		WHERE tenant_id = ? AND client_id = ? AND status = ?`)
	rows, err := db.sql.QueryContext(ctx, query, defaultTenant(tenantID), clientID, status)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var newest *ClientSession
	var newestAt time.Time
	for rows.Next() {
		session, at, known, err := scanClientSessionWithOrder(rows)
		if err != nil {
			return nil, err
		}
		// MySQL/MariaDB collations may ignore case or trailing spaces. Database
		// candidate filtering must not broaden tenant or online-status identity.
		if session.TenantID != defaultTenant(tenantID) || session.ClientID != clientID || session.Status != status {
			continue
		}
		if !known {
			// We cannot establish which online session is current. Do not borrow
			// capabilities from a different row or hide an invalid connection time
			// by falling back to HTTP login time.
			return nil, nil
		}
		if newest == nil || at.After(newestAt) || (at.Equal(newestAt) && session.ID > newest.ID) {
			current := session
			newest, newestAt = &current, at
		}
	}
	return newest, rows.Err()
}

// ClientHasOnlineMessageReceiveCapability matches Java's anyMatch across all online sessions.
func (db *DB) ListClientSessionsByClientIDsAndStatus(ctx context.Context, tenantID string, clientIDs []int64, status string) ([]ClientSession, error) {
	if len(clientIDs) == 0 {
		return nil, nil
	}
	query := db.rebind(`SELECT id, tenant_id, credential_id, identity_id, client_id, client_name,
		token_hash, status, machine_fingerprint, os_user, hostname, os_name, os_version, os_arch,
		client_version, java_version, local_addresses, message_send_capable, message_receive_capable,
		message_attachments_capable, message_media_preview_capable, message_max_attachment_bytes,
		peer_service_discovery_version, peer_service_applications, client_egress_version,
		client_egress_domain_targets, client_egress_ipv6_targets, http_login_at, netty_connected_at, disconnected_at, expires_at, channel_id, remote_address
		FROM specus_client_session
		WHERE tenant_id = ? AND status = ? AND client_id IN (` + placeholders(len(clientIDs)) + `)`)
	args := []any{defaultTenant(tenantID), status}
	for _, id := range clientIDs {
		args = append(args, id)
	}
	rows, err := db.sql.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var sessions []ClientSession
	for rows.Next() {
		session, err := scanClientSession(rows)
		if err != nil {
			return nil, err
		}
		sessions = append(sessions, session)
	}
	return sessions, rows.Err()
}

func (db *DB) ClientHasOnlineMessageReceiveCapability(ctx context.Context, tenantID string, clientID int64, status string) (bool, error) {
	query := db.rebind(`SELECT COUNT(*) FROM specus_client_session
		WHERE tenant_id = ? AND client_id = ? AND status = ? AND ` + db.clientMessageReceivePredicate())
	var count int64
	if err := db.sql.QueryRowContext(ctx, query, defaultTenant(tenantID), clientID, status).Scan(&count); err != nil {
		return false, err
	}
	return count > 0, nil
}

func (db *DB) clientMessageCapabilityValue(value bool) any {
	if db.dialect == DialectPostgres {
		return value
	}
	return boolToInt(value)
}

func (db *DB) clientMessageReceivePredicate() string {
	if db.dialect == DialectPostgres {
		return "message_receive_capable"
	}
	return "message_receive_capable <> 0"
}

// MarkClientSessionOnline records the successful control-channel authentication.
func (db *DB) MarkClientSessionOnline(ctx context.Context, id int64, status, channelID, remoteAddress string, when time.Time) error {
	if id <= 0 {
		return nil
	}
	_, err := db.markSessionOnline(ctx, db.sql, id, status, channelID, remoteAddress, when)
	return err
}

func (db *DB) markSessionOnline(ctx context.Context, runner sqlRunner, id int64, status, channelID, remoteAddress string, when time.Time) (sql.Result, error) {
	query := db.rebind(`UPDATE specus_client_session
		SET status = ?, netty_connected_at = ?, disconnected_at = NULL, channel_id = ?, remote_address = ?
		WHERE id = ?`)
	return runner.ExecContext(ctx, query, status, formatTime(when), nullableSessionText(channelID),
		nullableSessionText(remoteAddress), id)
}

var ErrMarkSessionOnline = errors.New("could not mark runtime session online")

// Commit both halves before publishing the login to channel subscribers.
func (db *DB) RecordOnlineControlLogin(ctx context.Context, record ConnectionRecord, sessionID int64, status, channelID, remote string) (int64, error) {
	tx, err := db.sql.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	result, err := db.markSessionOnline(ctx, tx, sessionID, status, channelID, remote, record.ConnectedAt)
	if err != nil {
		return 0, errors.Join(ErrMarkSessionOnline, err)
	}
	rows, err := result.RowsAffected()
	if err != nil || rows != 1 {
		return 0, errors.Join(ErrMarkSessionOnline, err)
	}
	id, err := db.insertConnectionRecord(ctx, tx, record)
	if err != nil {
		return 0, err
	}
	if err = tx.Commit(); err != nil {
		return 0, err
	}
	return id, nil
}

// MarkClientSessionDisconnected stamps a client runtime session as disconnected.
func (db *DB) MarkClientSessionDisconnected(ctx context.Context, id int64, status string, when time.Time) error {
	if id <= 0 {
		return nil
	}
	query := db.rebind(`UPDATE specus_client_session
		SET status = ?, disconnected_at = COALESCE(disconnected_at, ?)
		WHERE id = ?`)
	_, err := db.sql.ExecContext(ctx, query, status, formatTime(when), id)
	return err
}

// MarkClientSessionDisconnectedForChannel cannot retire a newer physical connection that
// reused the authenticated session ID. The predicate and update are one native DB statement.
func (db *DB) MarkClientSessionDisconnectedForChannel(ctx context.Context, id int64, channelID, status string, when time.Time) (bool, error) {
	if id <= 0 || strings.TrimSpace(channelID) == "" {
		return false, nil
	}
	query := db.rebind(`UPDATE specus_client_session
		SET status = ?, disconnected_at = COALESCE(disconnected_at, ?)
		WHERE id = ? AND channel_id = ? AND status = 'NETTY_ONLINE'`)
	result, err := db.sql.ExecContext(ctx, query, status, formatTime(when), id, channelID)
	if err != nil {
		return false, err
	}
	count, err := result.RowsAffected()
	return count == 1, err
}

// CloseHTTPAuthenticatedClientSessions closes stale startup-login sessions for the same machine user.
func (db *DB) CloseHTTPAuthenticatedClientSessions(ctx context.Context, credentialID int64,
	machineFingerprint, osUser, fromStatus, toStatus string, when time.Time) (int64, error) {
	query := db.rebind(`UPDATE specus_client_session
		SET status = ?, disconnected_at = ?
		WHERE credential_id = ? AND machine_fingerprint = ? AND os_user = ? AND status = ?`)
	result, err := db.sql.ExecContext(ctx, query, toStatus, formatTime(when), credentialID,
		machineFingerprint, osUser, fromStatus)
	if err != nil {
		return 0, err
	}
	return result.RowsAffected()
}

// CloseClientSessionsByStatus closes every session currently in fromStatus.
func (db *DB) CloseClientSessionsByStatus(ctx context.Context, fromStatus, toStatus string, when time.Time) (int64, error) {
	query := db.rebind(`UPDATE specus_client_session
		SET status = ?, disconnected_at = COALESCE(disconnected_at, ?)
		WHERE status = ?`)
	result, err := db.sql.ExecContext(ctx, query, toStatus, formatTime(when), fromStatus)
	if err != nil {
		return 0, err
	}
	return result.RowsAffected()
}

type clientSessionScanner interface {
	Scan(dest ...any) error
}

func scanClientSession(scanner clientSessionScanner) (ClientSession, error) {
	session, _, _, err := scanClientSessionWithOrder(scanner)
	return session, err
}

func scanClientSessionWithOrder(scanner clientSessionScanner) (ClientSession, time.Time, bool, error) {
	var (
		session                             ClientSession
		hostname, osName, osVersion, osArch sql.NullString
		clientVersion, javaVersion          sql.NullString
		localAddresses                      sql.NullString
		nettyAt, disconnectedAt             sql.NullString
		channelID, remoteAddress            sql.NullString
		httpLoginAt, expiresAt              string
		messageSend, messageReceive         databaseBoolean
		messageAttachments, messagePreview  databaseBoolean
		peerApplications                    sql.NullString
		egressDomainTargets                 databaseBoolean
		egressIPv6Targets                   databaseBoolean
	)
	err := scanner.Scan(&session.ID, &session.TenantID, &session.CredentialID, &session.IdentityID,
		&session.ClientID, &session.ClientName, &session.TokenHash, &session.Status,
		&session.MachineFingerprint, &session.OSUser, &hostname, &osName, &osVersion, &osArch,
		&clientVersion, &javaVersion, &localAddresses, &messageSend,
		&messageReceive, &messageAttachments,
		&messagePreview, &session.MessageMaxAttachmentBytes,
		&session.PeerServiceDiscoveryVersion, &peerApplications, &session.ClientEgressVersion,
		&egressDomainTargets, &egressIPv6Targets, &httpLoginAt, &nettyAt, &disconnectedAt,
		&expiresAt, &channelID, &remoteAddress)
	if err != nil {
		return ClientSession{}, time.Time{}, false, err
	}
	session.Hostname = nullStringPtr(hostname)
	session.OSName = nullStringPtr(osName)
	session.OSVersion = nullStringPtr(osVersion)
	session.OSArch = nullStringPtr(osArch)
	session.ClientVersion = nullStringPtr(clientVersion)
	session.JavaVersion = nullStringPtr(javaVersion)
	session.LocalAddresses = nullStringPtr(localAddresses)
	session.MessageSendCapable = bool(messageSend)
	session.ClientEgressDomainTargets = bool(egressDomainTargets)
	session.ClientEgressIPv6Targets = bool(egressIPv6Targets)
	session.MessageReceiveCapable = bool(messageReceive)
	session.MessageAttachmentsCapable = bool(messageAttachments)
	session.MessageMediaPreviewCapable = bool(messagePreview)
	if peerApplications.Valid {
		session.PeerServiceApplications = peerApplications.String
	}
	session.HTTPLoginAt = parseTime(httpLoginAt)
	session.NettyConnectedAt = nullTimePtr(nettyAt)
	session.DisconnectedAt = nullTimePtr(disconnectedAt)
	session.ExpiresAt = parseTime(expiresAt)
	session.ChannelID = nullStringPtr(channelID)
	session.RemoteAddress = nullStringPtr(remoteAddress)
	timestamp := httpLoginAt
	if nettyAt.Valid && nettyAt.String != "" {
		timestamp = nettyAt.String
	}
	at, known := parseClientSessionInstant(timestamp)
	return session, at, known, nil
}

func nullableSessionText(value string) any {
	if strings.TrimSpace(value) == "" {
		return nil
	}
	return value
}
