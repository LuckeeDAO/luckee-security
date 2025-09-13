//! 安全核心合约
//! 
//! 负责安全系统的核心功能，包括权限管理、事件记录、紧急控制等。

use cosmwasm_std::{
    entry_point, to_binary, Binary, Deps, DepsMut, Env, MessageInfo, Response, StdResult,
    Addr, Uint128, Timestamp, WasmMsg, CosmosMsg
};
use cosmwasm_schema::{cw_serde, QueryResponses};
use cw_storage_plus::{Map, Item};
use security_interface::{
    Permission, SecurityEvent, SecurityEventType, SecuritySeverity, AuditRecord,
    SecurityConfig, SecurityStats, EmergencyStatus, SecurityRole,
    SecurityExecuteMsg, SecurityQueryMsg, SecurityError
};

// 版本信息
const CONTRACT_NAME: &str = "crates.io:security-core";
const CONTRACT_VERSION: &str = env!("CARGO_PKG_VERSION");

// 存储结构
const PERMISSIONS: Map<String, Permission> = Map::new("permissions");
const SECURITY_EVENTS: Map<String, SecurityEvent> = Map::new("security_events");
const AUDIT_RECORDS: Map<String, AuditRecord> = Map::new("audit_records");
const SECURITY_CONFIG: Item<SecurityConfig> = Item::new("security_config");
const SECURITY_STATS: Item<SecurityStats> = Item::new("security_stats");
const EMERGENCY_STATUS: Item<EmergencyStatus> = Item::new("emergency_status");
const NEXT_EVENT_ID: Item<u64> = Item::new("next_event_id");
const NEXT_AUDIT_ID: Item<u64> = Item::new("next_audit_id");

#[cw_serde]
pub struct InstantiateMsg {
    pub admin: String,
    pub emergency_threshold: Option<Uint128>,
    pub max_daily_transactions: Option<u32>,
    pub max_single_transaction: Option<Uint128>,
    pub audit_retention_days: Option<u32>,
}

#[entry_point]
pub fn instantiate(
    deps: DepsMut,
    _env: Env,
    info: MessageInfo,
    msg: InstantiateMsg,
) -> StdResult<Response> {
    let config = SecurityConfig {
        emergency_threshold: msg.emergency_threshold.unwrap_or(Uint128::from(1000000u128)),
        max_daily_transactions: msg.max_daily_transactions.unwrap_or(1000),
        max_single_transaction: msg.max_single_transaction.unwrap_or(Uint128::from(100000u128)),
        audit_retention_days: msg.audit_retention_days.unwrap_or(365),
        permission_check_required: true,
        emergency_pause_enabled: true,
        multi_sig_required: false,
        time_lock_duration: 86400, // 24小时
    };
    
    let stats = SecurityStats {
        total_events: 0,
        critical_events: 0,
        resolved_events: 0,
        active_permissions: 0,
        total_audit_records: 0,
        emergency_stops: 0,
        last_audit_time: None,
    };
    
    // 创建管理员权限
    let admin_permission = Permission {
        address: msg.admin.clone(),
        role: SecurityRole::SuperAdmin,
        granted_at: _env.block.time,
        granted_by: "system".to_string(),
        expires_at: None,
        permissions: vec![
            "grant_permission".to_string(),
            "revoke_permission".to_string(),
            "pause_system".to_string(),
            "emergency_stop".to_string(),
            "upgrade_contract".to_string(),
        ],
        active: true,
    };
    
    SECURITY_CONFIG.save(deps.storage, &config)?;
    SECURITY_STATS.save(deps.storage, &stats)?;
    EMERGENCY_STATUS.save(deps.storage, &EmergencyStatus::Normal)?;
    NEXT_EVENT_ID.save(deps.storage, &1u64)?;
    NEXT_AUDIT_ID.save(deps.storage, &1u64)?;
    PERMISSIONS.save(deps.storage, &msg.admin, &admin_permission)?;
    
    // 更新统计信息
    update_stats(deps.storage, |stats| {
        stats.active_permissions = 1;
    })?;
    
    Ok(Response::new()
        .add_attribute("method", "instantiate")
        .add_attribute("admin", msg.admin))
}

#[entry_point]
pub fn execute(
    deps: DepsMut,
    env: Env,
    info: MessageInfo,
    msg: SecurityExecuteMsg,
) -> StdResult<Response> {
    // 检查紧急状态
    let emergency_status = EMERGENCY_STATUS.load(deps.storage)?;
    if matches!(emergency_status, EmergencyStatus::Emergency | EmergencyStatus::Paused) {
        return Err(SecurityError::EmergencyStatus.into());
    }
    
    match msg {
        SecurityExecuteMsg::GrantPermission {
            address,
            role,
            permissions,
            expires_at,
        } => {
            execute_grant_permission(deps, env, info, address, role, permissions, expires_at)
        }
        SecurityExecuteMsg::RevokePermission { address, reason } => {
            execute_revoke_permission(deps, env, info, address, reason)
        }
        SecurityExecuteMsg::PauseSystem { reason } => {
            execute_pause_system(deps, env, info, reason)
        }
        SecurityExecuteMsg::ResumeSystem { reason } => {
            execute_resume_system(deps, env, info, reason)
        }
        SecurityExecuteMsg::EmergencyStop { reason } => {
            execute_emergency_stop(deps, env, info, reason)
        }
        SecurityExecuteMsg::RecordSecurityEvent {
            event_type,
            severity,
            description,
            target,
        } => {
            execute_record_security_event(deps, env, info, event_type, severity, description, target)
        }
        SecurityExecuteMsg::ResolveSecurityEvent { event_id, resolution } => {
            execute_resolve_security_event(deps, env, info, event_id, resolution)
        }
        SecurityExecuteMsg::UpdateSecurityConfig { config } => {
            execute_update_security_config(deps, env, info, config)
        }
        SecurityExecuteMsg::PerformAudit { scope, auditor } => {
            execute_perform_audit(deps, env, info, scope, auditor)
        }
        SecurityExecuteMsg::UpgradeContract {
            contract_addr,
            new_code_id,
            migration_msg,
        } => {
            execute_upgrade_contract(deps, env, info, contract_addr, new_code_id, migration_msg)
        }
    }
}

#[entry_point]
pub fn query(deps: Deps, _env: Env, msg: SecurityQueryMsg) -> StdResult<Binary> {
    match msg {
        SecurityQueryMsg::GetPermission { address } => {
            to_binary(&query_permission(deps, address)?)
        }
        SecurityQueryMsg::GetAllPermissions {} => {
            to_binary(&query_all_permissions(deps)?)
        }
        SecurityQueryMsg::CheckPermission { address, required_role } => {
            to_binary(&query_check_permission(deps, address, required_role)?)
        }
        SecurityQueryMsg::GetSecurityEvent { event_id } => {
            to_binary(&query_security_event(deps, event_id)?)
        }
        SecurityQueryMsg::GetAllSecurityEvents { start_after, limit } => {
            to_binary(&query_all_security_events(deps, start_after, limit)?)
        }
        SecurityQueryMsg::GetUnresolvedEvents {} => {
            to_binary(&query_unresolved_events(deps)?)
        }
        SecurityQueryMsg::GetAuditRecord { record_id } => {
            to_binary(&query_audit_record(deps, record_id)?)
        }
        SecurityQueryMsg::GetAllAuditRecords { start_after, limit } => {
            to_binary(&query_all_audit_records(deps, start_after, limit)?)
        }
        SecurityQueryMsg::GetSecurityConfig {} => {
            to_binary(&query_security_config(deps)?)
        }
        SecurityQueryMsg::GetSecurityStats {} => {
            to_binary(&query_security_stats(deps)?)
        }
        SecurityQueryMsg::GetEmergencyStatus {} => {
            to_binary(&query_emergency_status(deps)?)
        }
    }
}

// 执行函数实现
fn execute_grant_permission(
    deps: DepsMut,
    env: Env,
    info: MessageInfo,
    address: String,
    role: SecurityRole,
    permissions: Vec<String>,
    expires_at: Option<Timestamp>,
) -> StdResult<Response> {
    // 检查权限
    if !has_permission(deps.as_ref(), &info.sender.to_string(), SecurityRole::Admin) {
        return Err(SecurityError::InsufficientPermission.into());
    }
    
    // 检查权限是否已存在
    if PERMISSIONS.has(deps.storage, &address) {
        return Err(SecurityError::PermissionAlreadyExists.into());
    }
    
    // 创建权限
    let permission = Permission {
        address: address.clone(),
        role,
        granted_at: env.block.time,
        granted_by: info.sender.to_string(),
        expires_at,
        permissions,
        active: true,
    };
    
    // 保存权限
    PERMISSIONS.save(deps.storage, &address, &permission)?;
    
    // 记录审计
    record_audit(deps.storage, &env, &info, "grant_permission", &address, "Permission granted")?;
    
    // 更新统计信息
    update_stats(deps.storage, |stats| {
        stats.active_permissions += 1;
    })?;
    
    Ok(Response::new()
        .add_attribute("method", "grant_permission")
        .add_attribute("address", address)
        .add_attribute("role", format!("{:?}", role)))
}

fn execute_revoke_permission(
    deps: DepsMut,
    env: Env,
    info: MessageInfo,
    address: String,
    reason: String,
) -> StdResult<Response> {
    // 检查权限
    if !has_permission(deps.as_ref(), &info.sender.to_string(), SecurityRole::Admin) {
        return Err(SecurityError::InsufficientPermission.into());
    }
    
    // 获取权限
    let mut permission = PERMISSIONS.load(deps.storage, &address)
        .map_err(|_| SecurityError::PermissionNotFound.into())?;
    
    // 撤销权限
    permission.active = false;
    PERMISSIONS.save(deps.storage, &address, &permission)?;
    
    // 记录审计
    record_audit(deps.storage, &env, &info, "revoke_permission", &address, &reason)?;
    
    // 更新统计信息
    update_stats(deps.storage, |stats| {
        stats.active_permissions = stats.active_permissions.saturating_sub(1);
    })?;
    
    Ok(Response::new()
        .add_attribute("method", "revoke_permission")
        .add_attribute("address", address)
        .add_attribute("reason", reason))
}

fn execute_pause_system(
    deps: DepsMut,
    env: Env,
    info: MessageInfo,
    reason: String,
) -> StdResult<Response> {
    // 检查权限
    if !has_permission(deps.as_ref(), &info.sender.to_string(), SecurityRole::Admin) {
        return Err(SecurityError::InsufficientPermission.into());
    }
    
    // 更新紧急状态
    EMERGENCY_STATUS.save(deps.storage, &EmergencyStatus::Paused)?;
    
    // 记录安全事件
    record_security_event(
        deps.storage,
        &env,
        SecurityEventType::SystemPause,
        SecuritySeverity::High,
        &reason,
        None,
    )?;
    
    // 记录审计
    record_audit(deps.storage, &env, &info, "pause_system", "system", &reason)?;
    
    Ok(Response::new()
        .add_attribute("method", "pause_system")
        .add_attribute("reason", reason))
}

fn execute_resume_system(
    deps: DepsMut,
    env: Env,
    info: MessageInfo,
    reason: String,
) -> StdResult<Response> {
    // 检查权限
    if !has_permission(deps.as_ref(), &info.sender.to_string(), SecurityRole::Admin) {
        return Err(SecurityError::InsufficientPermission.into());
    }
    
    // 更新紧急状态
    EMERGENCY_STATUS.save(deps.storage, &EmergencyStatus::Normal)?;
    
    // 记录审计
    record_audit(deps.storage, &env, &info, "resume_system", "system", &reason)?;
    
    Ok(Response::new()
        .add_attribute("method", "resume_system")
        .add_attribute("reason", reason))
}

fn execute_emergency_stop(
    deps: DepsMut,
    env: Env,
    info: MessageInfo,
    reason: String,
) -> StdResult<Response> {
    // 检查权限
    if !has_permission(deps.as_ref(), &info.sender.to_string(), SecurityRole::EmergencyResponder) {
        return Err(SecurityError::InsufficientPermission.into());
    }
    
    // 更新紧急状态
    EMERGENCY_STATUS.save(deps.storage, &EmergencyStatus::Emergency)?;
    
    // 记录安全事件
    record_security_event(
        deps.storage,
        &env,
        SecurityEventType::EmergencyStop,
        SecuritySeverity::Critical,
        &reason,
        None,
    )?;
    
    // 记录审计
    record_audit(deps.storage, &env, &info, "emergency_stop", "system", &reason)?;
    
    // 更新统计信息
    update_stats(deps.storage, |stats| {
        stats.emergency_stops += 1;
    })?;
    
    Ok(Response::new()
        .add_attribute("method", "emergency_stop")
        .add_attribute("reason", reason))
}

fn execute_record_security_event(
    deps: DepsMut,
    env: Env,
    info: MessageInfo,
    event_type: SecurityEventType,
    severity: SecuritySeverity,
    description: String,
    target: Option<String>,
) -> StdResult<Response> {
    // 检查权限
    if !has_permission(deps.as_ref(), &info.sender.to_string(), SecurityRole::Auditor) {
        return Err(SecurityError::InsufficientPermission.into());
    }
    
    // 记录安全事件
    record_security_event(
        deps.storage,
        &env,
        event_type,
        severity,
        &description,
        target.as_deref(),
    )?;
    
    Ok(Response::new()
        .add_attribute("method", "record_security_event")
        .add_attribute("event_type", format!("{:?}", event_type))
        .add_attribute("severity", format!("{:?}", severity)))
}

fn execute_resolve_security_event(
    deps: DepsMut,
    env: Env,
    info: MessageInfo,
    event_id: String,
    resolution: String,
) -> StdResult<Response> {
    // 检查权限
    if !has_permission(deps.as_ref(), &info.sender.to_string(), SecurityRole::Admin) {
        return Err(SecurityError::InsufficientPermission.into());
    }
    
    // 获取安全事件
    let mut event = SECURITY_EVENTS.load(deps.storage, &event_id)
        .map_err(|_| SecurityError::SecurityEventNotFound.into())?;
    
    // 解决事件
    event.resolved = true;
    event.resolution = Some(resolution.clone());
    SECURITY_EVENTS.save(deps.storage, &event_id, &event)?;
    
    // 记录审计
    record_audit(deps.storage, &env, &info, "resolve_security_event", &event_id, &resolution)?;
    
    // 更新统计信息
    update_stats(deps.storage, |stats| {
        stats.resolved_events += 1;
    })?;
    
    Ok(Response::new()
        .add_attribute("method", "resolve_security_event")
        .add_attribute("event_id", event_id)
        .add_attribute("resolution", resolution))
}

fn execute_update_security_config(
    deps: DepsMut,
    env: Env,
    info: MessageInfo,
    config: SecurityConfig,
) -> StdResult<Response> {
    // 检查权限
    if !has_permission(deps.as_ref(), &info.sender.to_string(), SecurityRole::SuperAdmin) {
        return Err(SecurityError::InsufficientPermission.into());
    }
    
    // 更新配置
    SECURITY_CONFIG.save(deps.storage, &config)?;
    
    // 记录审计
    record_audit(deps.storage, &env, &info, "update_security_config", "system", "Configuration updated")?;
    
    Ok(Response::new()
        .add_attribute("method", "update_security_config"))
}

fn execute_perform_audit(
    deps: DepsMut,
    env: Env,
    info: MessageInfo,
    scope: String,
    auditor: String,
) -> StdResult<Response> {
    // 检查权限
    if !has_permission(deps.as_ref(), &info.sender.to_string(), SecurityRole::Auditor) {
        return Err(SecurityError::InsufficientPermission.into());
    }
    
    // 记录审计
    record_audit(deps.storage, &env, &info, "perform_audit", &scope, &format!("Audit performed by {}", auditor))?;
    
    // 更新统计信息
    update_stats(deps.storage, |stats| {
        stats.last_audit_time = Some(env.block.time);
    })?;
    
    Ok(Response::new()
        .add_attribute("method", "perform_audit")
        .add_attribute("scope", scope)
        .add_attribute("auditor", auditor))
}

fn execute_upgrade_contract(
    deps: DepsMut,
    env: Env,
    info: MessageInfo,
    contract_addr: String,
    new_code_id: u64,
    migration_msg: Option<Binary>,
) -> StdResult<Response> {
    // 检查权限
    if !has_permission(deps.as_ref(), &info.sender.to_string(), SecurityRole::SuperAdmin) {
        return Err(SecurityError::InsufficientPermission.into());
    }
    
    // 构建升级消息
    let upgrade_msg = WasmMsg::Migrate {
        contract_addr,
        new_code_id,
        msg: migration_msg.unwrap_or_default(),
    };
    
    // 记录审计
    record_audit(deps.storage, &env, &info, "upgrade_contract", &contract_addr, &format!("Upgraded to code_id {}", new_code_id))?;
    
    Ok(Response::new()
        .add_message(upgrade_msg)
        .add_attribute("method", "upgrade_contract")
        .add_attribute("contract_addr", contract_addr)
        .add_attribute("new_code_id", new_code_id.to_string()))
}

// 查询函数实现
fn query_permission(deps: Deps, address: String) -> StdResult<Permission> {
    PERMISSIONS.load(deps.storage, &address)
        .map_err(|_| SecurityError::PermissionNotFound.into())
}

fn query_all_permissions(deps: Deps) -> StdResult<Vec<Permission>> {
    let mut permissions = Vec::new();
    for result in PERMISSIONS.range(deps.storage, None, None, cosmwasm_std::Order::Ascending) {
        let (_, permission) = result?;
        permissions.push(permission);
    }
    Ok(permissions)
}

fn query_check_permission(deps: Deps, address: String, required_role: SecurityRole) -> StdResult<bool> {
    Ok(has_permission(deps, &address, required_role))
}

fn query_security_event(deps: Deps, event_id: String) -> StdResult<SecurityEvent> {
    SECURITY_EVENTS.load(deps.storage, &event_id)
        .map_err(|_| SecurityError::SecurityEventNotFound.into())
}

fn query_all_security_events(
    deps: Deps,
    start_after: Option<String>,
    limit: Option<u32>,
) -> StdResult<Vec<SecurityEvent>> {
    let limit = limit.unwrap_or(30).min(30) as usize;
    let start = start_after.map(|s| cosmwasm_std::Bound::ExclusiveRaw(s.into()));
    
    let mut events = Vec::new();
    for result in SECURITY_EVENTS.range(deps.storage, start, None, cosmwasm_std::Order::Ascending)
        .take(limit)
    {
        let (_, event) = result?;
        events.push(event);
    }
    Ok(events)
}

fn query_unresolved_events(deps: Deps) -> StdResult<Vec<SecurityEvent>> {
    let mut unresolved_events = Vec::new();
    for result in SECURITY_EVENTS.range(deps.storage, None, None, cosmwasm_std::Order::Ascending) {
        let (_, event) = result?;
        if !event.resolved {
            unresolved_events.push(event);
        }
    }
    Ok(unresolved_events)
}

fn query_audit_record(deps: Deps, record_id: String) -> StdResult<AuditRecord> {
    AUDIT_RECORDS.load(deps.storage, &record_id)
        .map_err(|_| SecurityError::AuditRecordNotFound.into())
}

fn query_all_audit_records(
    deps: Deps,
    start_after: Option<String>,
    limit: Option<u32>,
) -> StdResult<Vec<AuditRecord>> {
    let limit = limit.unwrap_or(30).min(30) as usize;
    let start = start_after.map(|s| cosmwasm_std::Bound::ExclusiveRaw(s.into()));
    
    let mut records = Vec::new();
    for result in AUDIT_RECORDS.range(deps.storage, start, None, cosmwasm_std::Order::Ascending)
        .take(limit)
    {
        let (_, record) = result?;
        records.push(record);
    }
    Ok(records)
}

fn query_security_config(deps: Deps) -> StdResult<SecurityConfig> {
    SECURITY_CONFIG.load(deps.storage)
}

fn query_security_stats(deps: Deps) -> StdResult<SecurityStats> {
    SECURITY_STATS.load(deps.storage)
}

fn query_emergency_status(deps: Deps) -> StdResult<EmergencyStatus> {
    EMERGENCY_STATUS.load(deps.storage)
}

// 辅助函数
fn has_permission(deps: Deps, address: &str, required_role: SecurityRole) -> bool {
    if let Ok(permission) = PERMISSIONS.load(deps.storage, address) {
        if !permission.active {
            return false;
        }
        
        if let Some(expires_at) = permission.expires_at {
            if cosmwasm_std::Timestamp::from_seconds(0) > expires_at {
                return false;
            }
        }
        
        // 检查角色权限
        match required_role {
            SecurityRole::SuperAdmin => matches!(permission.role, SecurityRole::SuperAdmin),
            SecurityRole::Admin => matches!(permission.role, SecurityRole::SuperAdmin | SecurityRole::Admin),
            SecurityRole::Operator => matches!(permission.role, SecurityRole::SuperAdmin | SecurityRole::Admin | SecurityRole::Operator),
            SecurityRole::Auditor => matches!(permission.role, SecurityRole::SuperAdmin | SecurityRole::Admin | SecurityRole::Auditor),
            SecurityRole::EmergencyResponder => matches!(permission.role, SecurityRole::SuperAdmin | SecurityRole::Admin | SecurityRole::EmergencyResponder),
            SecurityRole::Observer => true, // 观察者权限最低
        }
    } else {
        false
    }
}

fn record_security_event(
    storage: &mut dyn cosmwasm_std::Storage,
    env: &Env,
    event_type: SecurityEventType,
    severity: SecuritySeverity,
    description: &str,
    target: Option<&str>,
) -> StdResult<()> {
    let event_id = NEXT_EVENT_ID.load(storage)?;
    NEXT_EVENT_ID.save(storage, &(event_id + 1))?;
    
    let event = SecurityEvent {
        event_id: event_id.to_string(),
        event_type,
        severity,
        description: description.to_string(),
        actor: "system".to_string(),
        target: target.map(|t| t.to_string()),
        timestamp: env.block.time,
        resolved: false,
        resolution: None,
    };
    
    SECURITY_EVENTS.save(storage, &event_id.to_string(), &event)?;
    
    // 更新统计信息
    update_stats(storage, |stats| {
        stats.total_events += 1;
        if matches!(severity, SecuritySeverity::Critical) {
            stats.critical_events += 1;
        }
    })?;
    
    Ok(())
}

fn record_audit(
    storage: &mut dyn cosmwasm_std::Storage,
    env: &Env,
    info: &MessageInfo,
    action: &str,
    target: &str,
    details: &str,
) -> StdResult<()> {
    let record_id = NEXT_AUDIT_ID.load(storage)?;
    NEXT_AUDIT_ID.save(storage, &(record_id + 1))?;
    
    let record = AuditRecord {
        record_id: record_id.to_string(),
        action: action.to_string(),
        actor: info.sender.to_string(),
        target: Some(target.to_string()),
        details: details.to_string(),
        timestamp: env.block.time,
        block_height: env.block.height,
        transaction_hash: None,
        success: true,
        error_message: None,
    };
    
    AUDIT_RECORDS.save(storage, &record_id.to_string(), &record)?;
    
    // 更新统计信息
    update_stats(storage, |stats| {
        stats.total_audit_records += 1;
    })?;
    
    Ok(())
}

fn update_stats<F>(storage: &mut dyn cosmwasm_std::Storage, update_fn: F) -> StdResult<()>
where
    F: FnOnce(&mut SecurityStats),
{
    let mut stats = SECURITY_STATS.load(storage)?;
    update_fn(&mut stats);
    SECURITY_STATS.save(storage, &stats)
}

impl From<SecurityError> for cosmwasm_std::StdError {
    fn from(err: SecurityError) -> Self {
        cosmwasm_std::StdError::generic_err(err.to_string())
    }
}
