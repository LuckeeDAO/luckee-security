//! Security 标准接口定义
//! 
//! 定义了安全系统的标准接口，包括权限管理、审计、紧急控制等。

use cosmwasm_schema::{cw_serde, QueryResponses};
use cosmwasm_std::{Addr, Uint128, Timestamp, Binary, Decimal};

/// 权限角色
#[cw_serde]
pub enum SecurityRole {
    /// 超级管理员
    SuperAdmin,
    /// 管理员
    Admin,
    /// 操作员
    Operator,
    /// 审计员
    Auditor,
    /// 紧急响应员
    EmergencyResponder,
    /// 观察者
    Observer,
}

/// 权限信息
#[cw_serde]
pub struct Permission {
    pub address: String,
    pub role: SecurityRole,
    pub granted_at: Timestamp,
    pub granted_by: String,
    pub expires_at: Option<Timestamp>,
    pub permissions: Vec<String>,
    pub active: bool,
}

/// 安全事件
#[cw_serde]
pub struct SecurityEvent {
    pub event_id: String,
    pub event_type: SecurityEventType,
    pub severity: SecuritySeverity,
    pub description: String,
    pub actor: String,
    pub target: Option<String>,
    pub timestamp: Timestamp,
    pub resolved: bool,
    pub resolution: Option<String>,
}

/// 安全事件类型
#[cw_serde]
pub enum SecurityEventType {
    /// 权限变更
    PermissionChange,
    /// 异常访问
    UnauthorizedAccess,
    /// 系统暂停
    SystemPause,
    /// 紧急停止
    EmergencyStop,
    /// 审计发现
    AuditFinding,
    /// 配置变更
    ConfigurationChange,
    /// 合约升级
    ContractUpgrade,
    /// 资金转移
    FundTransfer,
}

/// 安全严重程度
#[cw_serde]
pub enum SecuritySeverity {
    /// 低
    Low,
    /// 中
    Medium,
    /// 高
    High,
    /// 严重
    Critical,
}

/// 审计记录
#[cw_serde]
pub struct AuditRecord {
    pub record_id: String,
    pub action: String,
    pub actor: String,
    pub target: Option<String>,
    pub details: String,
    pub timestamp: Timestamp,
    pub block_height: u64,
    pub transaction_hash: Option<String>,
    pub success: bool,
    pub error_message: Option<String>,
}

/// 紧急控制状态
#[cw_serde]
pub enum EmergencyStatus {
    /// 正常
    Normal,
    /// 警告
    Warning,
    /// 紧急
    Emergency,
    /// 暂停
    Paused,
    /// 恢复中
    Recovering,
}

/// 安全配置
#[cw_serde]
pub struct SecurityConfig {
    pub emergency_threshold: Uint128,
    pub max_daily_transactions: u32,
    pub max_single_transaction: Uint128,
    pub audit_retention_days: u32,
    pub permission_check_required: bool,
    pub emergency_pause_enabled: bool,
    pub multi_sig_required: bool,
    pub time_lock_duration: u64,
}

/// 安全统计
#[cw_serde]
pub struct SecurityStats {
    pub total_events: u64,
    pub critical_events: u64,
    pub resolved_events: u64,
    pub active_permissions: u64,
    pub total_audit_records: u64,
    pub emergency_stops: u64,
    pub last_audit_time: Option<Timestamp>,
}

/// 安全执行消息
#[cw_serde]
pub enum SecurityExecuteMsg {
    /// 授予权限
    GrantPermission {
        address: String,
        role: SecurityRole,
        permissions: Vec<String>,
        expires_at: Option<Timestamp>,
    },
    /// 撤销权限
    RevokePermission {
        address: String,
        reason: String,
    },
    /// 暂停系统
    PauseSystem {
        reason: String,
    },
    /// 恢复系统
    ResumeSystem {
        reason: String,
    },
    /// 紧急停止
    EmergencyStop {
        reason: String,
    },
    /// 记录安全事件
    RecordSecurityEvent {
        event_type: SecurityEventType,
        severity: SecuritySeverity,
        description: String,
        target: Option<String>,
    },
    /// 解决安全事件
    ResolveSecurityEvent {
        event_id: String,
        resolution: String,
    },
    /// 更新安全配置
    UpdateSecurityConfig {
        config: SecurityConfig,
    },
    /// 执行审计
    PerformAudit {
        scope: String,
        auditor: String,
    },
    /// 升级合约
    UpgradeContract {
        contract_addr: String,
        new_code_id: u64,
        migration_msg: Option<Binary>,
    },
}

/// 安全查询消息
#[cw_serde]
#[derive(QueryResponses)]
pub enum SecurityQueryMsg {
    /// 获取权限信息
    #[returns(Permission)]
    GetPermission { address: String },
    
    /// 获取所有权限
    #[returns(Vec<Permission>)]
    GetAllPermissions {},
    
    /// 检查权限
    #[returns(bool)]
    CheckPermission { 
        address: String, 
        required_role: SecurityRole 
    },
    
    /// 获取安全事件
    #[returns(SecurityEvent)]
    GetSecurityEvent { event_id: String },
    
    /// 获取所有安全事件
    #[returns(Vec<SecurityEvent>)]
    GetAllSecurityEvents { 
        start_after: Option<String>, 
        limit: Option<u32> 
    },
    
    /// 获取未解决的安全事件
    #[returns(Vec<SecurityEvent>)]
    GetUnresolvedEvents {},
    
    /// 获取审计记录
    #[returns(AuditRecord)]
    GetAuditRecord { record_id: String },
    
    /// 获取所有审计记录
    #[returns(Vec<AuditRecord>)]
    GetAllAuditRecords { 
        start_after: Option<String>, 
        limit: Option<u32> 
    },
    
    /// 获取安全配置
    #[returns(SecurityConfig)]
    GetSecurityConfig {},
    
    /// 获取安全统计
    #[returns(SecurityStats)]
    GetSecurityStats {},
    
    /// 获取紧急状态
    #[returns(EmergencyStatus)]
    GetEmergencyStatus {},
}

/// 多签消息
#[cw_serde]
pub struct MultiSigMessage {
    pub message_id: String,
    pub action: String,
    pub parameters: Binary,
    pub proposer: String,
    pub approvers: Vec<String>,
    pub required_approvals: u32,
    pub created_at: Timestamp,
    pub executed: bool,
    pub executed_at: Option<Timestamp>,
}

/// 时间锁
#[cw_serde]
pub struct TimeLock {
    pub lock_id: String,
    pub action: String,
    pub parameters: Binary,
    pub proposer: String,
    pub delay: u64,
    pub created_at: Timestamp,
    pub executed: bool,
    pub executed_at: Option<Timestamp>,
}

/// 安全错误类型
#[cw_serde]
pub enum SecurityError {
    /// 权限不足
    InsufficientPermission,
    /// 权限已存在
    PermissionAlreadyExists,
    /// 权限不存在
    PermissionNotFound,
    /// 权限已过期
    PermissionExpired,
    /// 系统已暂停
    SystemPaused,
    /// 紧急状态
    EmergencyStatus,
    /// 多签验证失败
    MultiSigVerificationFailed,
    /// 时间锁未到期
    TimeLockNotExpired,
    /// 审计记录不存在
    AuditRecordNotFound,
    /// 安全事件不存在
    SecurityEventNotFound,
    /// 配置无效
    InvalidConfiguration,
    /// 权限不足
    Unauthorized,
    /// 参数无效
    InvalidParameter,
    /// 合约暂停
    ContractPaused,
    /// 未知错误
    Unknown,
}

impl std::fmt::Display for SecurityError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SecurityError::InsufficientPermission => write!(f, "Insufficient permission"),
            SecurityError::PermissionAlreadyExists => write!(f, "Permission already exists"),
            SecurityError::PermissionNotFound => write!(f, "Permission not found"),
            SecurityError::PermissionExpired => write!(f, "Permission expired"),
            SecurityError::SystemPaused => write!(f, "System paused"),
            SecurityError::EmergencyStatus => write!(f, "Emergency status"),
            SecurityError::MultiSigVerificationFailed => write!(f, "Multi-signature verification failed"),
            SecurityError::TimeLockNotExpired => write!(f, "Time lock not expired"),
            SecurityError::AuditRecordNotFound => write!(f, "Audit record not found"),
            SecurityError::SecurityEventNotFound => write!(f, "Security event not found"),
            SecurityError::InvalidConfiguration => write!(f, "Invalid configuration"),
            SecurityError::Unauthorized => write!(f, "Unauthorized"),
            SecurityError::InvalidParameter => write!(f, "Invalid parameter"),
            SecurityError::ContractPaused => write!(f, "Contract paused"),
            SecurityError::Unknown => write!(f, "Unknown error"),
        }
    }
}

impl std::error::Error for SecurityError {}
