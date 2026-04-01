# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Common Development Commands

### Building and Installation
```bash
# Install package in development mode (preferred for development)
pip install -e .

# Install with uv (used in CI)
uv pip install . --system

# Using build system (hatchling)
pip install build
python -m build

# Install with development dependencies
pip install -e .[dev]
```

### Testing
```bash
# Run all tests with coverage (matches pyproject.toml pytest config)
pytest

# Run specific test files
pytest tests/test_security_analysis.py
pytest tests/core/test_auth.py
pytest tests/core/test_policy.py
pytest tests/test_openai_agent_adapter.py

# Run tests with verbose output and coverage report
pytest -v --cov=zta_agent --cov-report=term-missing
```

### Linting
```bash
# Run ruff linter (required in CI)
ruff check .

# Auto-fix linting issues
ruff check . --fix
```

### Development Setup
```bash
# Copy environment configuration
cp .env.example .env
# Edit .env with real API keys and OAuth credentials

# Run example integrations
python examples/basic_usage.py
python examples/crewai_example.py
python examples/autogen_example.py
python examples/openai_agent_example.py
python examples/langgraph_example.py    # Requires OPENAI_API_KEY

# Test framework integrations
python examples/test_crewai.py
python examples/test_autogen.py

# Google OAuth end-to-end test
python examples/google_oauth_end_to_end.py
```

### CI/CD Pipeline
The GitHub Actions workflow (`.github/workflows/ci.yml`) runs on push/PR to `main`:
1. Sets up Python 3.11
2. Installs `uv` for fast dependency management
3. Runs `ruff check .` for linting
4. Runs `pytest` for tests
5. Builds the package with `python -m build`
6. Uploads artifacts to GitHub
7. Publishes to PyPI on version tags (placeholder, currently disabled)

## Architecture Overview

### Repository Structure
```
ZeroTrustAgent/
├── zta_agent/                  # Main package
│   ├── __init__.py             # Package entry point: initialize_agent()
│   ├── core/                   # Core security components
│   │   ├── auth.py             # AuthenticationManager
│   │   ├── policy.py           # PolicyEngine + Policy dataclass
│   │   ├── monitor.py          # SecurityMonitor + SecurityEvent
│   │   ├── credential_store.py # SQLAlchemy-backed credential persistence
│   │   ├── token_store.py      # SQLAlchemy-backed token persistence
│   │   ├── password_policy.py  # Password validation rules
│   │   ├── security_logger.py  # Singleton SecurityLogger wrapper
│   │   ├── security_monitor.py # Extended security monitor (separate from monitor.py)
│   │   ├── auth_providers/     # Authentication provider implementations
│   │   │   ├── base.py         # AuthenticationProvider ABC
│   │   │   ├── oauth.py        # Generic OAuth 2.0 provider
│   │   │   ├── certificate.py  # X.509 certificate provider
│   │   │   └── social/         # Social login providers
│   │   │       ├── google.py   # Google OAuth
│   │   │       ├── github.py   # GitHub OAuth
│   │   │       └── entra.py    # Microsoft Entra ID
│   │   ├── models/             # SQLAlchemy ORM models
│   │   │   ├── base.py         # Base, init_db(), get_session(), ZTA_DATABASE_URL
│   │   │   ├── credentials.py  # Credential model
│   │   │   └── token.py        # Token model
│   │   └── security_analysis/ # ML & LLM threat detection
│   │       ├── behavioral_analytics.py  # Isolation Forest + LSTM anomaly detection
│   │       ├── threat_hunter.py         # MITRE ATT&CK, IOC feeds, YARA rules
│   │       └── llm_analyzer.py          # Multi-provider LLM analysis
│   ├── integrations/           # Framework adapter implementations
│   │   ├── crewai_adapter.py   # CrewAI integration
│   │   ├── autogen_adapter.py  # AutoGen/pyautogen integration
│   │   └── openai_agent_adapter.py  # OpenAI Agents SDK integration
│   ├── together_config.py      # TogetherLLMConfig — Pydantic model for Together.ai LLM settings
│   ├── tools/
│   │   └── search_tool.py      # SecureSearchTool (DuckDuckGo via LangChain)
│   ├── utils/
│   │   ├── config.py           # load_config() - YAML config loader with validation
│   │   └── logger.py           # setup_logging(), get_logger(), SecurityLogger singleton
│   ├── Dockerfile
│   └── docker-compose.yml
├── config/
│   ├── policy.yaml             # Main configuration (auth, policies, monitoring)
│   ├── hunting_patterns.json   # Threat hunting detection rules
│   └── authentication.providers.example.yaml
├── tests/
│   ├── core/
│   │   ├── test_auth.py        # AuthenticationManager unit tests
│   │   └── test_policy.py      # PolicyEngine unit tests
│   ├── test_openai_agent_adapter.py
│   └── test_security_analysis.py
├── examples/                   # Usage examples for each integration
├── docs/                       # Additional documentation
├── pyproject.toml              # Build config (hatchling), deps, pytest settings
├── .env.example                # Environment variable template
└── .github/workflows/ci.yml    # CI/CD pipeline
```

### Core Framework Components

1. **`AuthenticationManager`** (`zta_agent/core/auth.py`)
   - JWT-based token issuance (access + refresh tokens) using HS256
   - Multi-provider dispatch: routes to the correct `AuthenticationProvider` by `credentials["provider"]`
   - Built-in providers: `password`, `oauth`, `certificate`, `google`, `github`, `entra`
   - Account lockout: tracks failed attempts via `CredentialStore`, locks after `max_failed_attempts`
   - Password management: bcrypt hashing, policy enforcement, password history
   - Token lifecycle: `generate_token()`, `validate_token()`, `revoke_token()`, `refresh_access_token()`

2. **`PolicyEngine`** (`zta_agent/core/policy.py`)
   - Evaluates policies in descending priority order; first match wins
   - Default deny: returns `False` if no policy matches
   - Supports dot-notation context keys (e.g., `"action_type"`, `"claims.sub"`)
   - Condition operators: `eq`, `ne`, `gt`, `lt`, `gte`, `lte`, `in`, `not_in`, `regex`, `contains`
   - Dynamic policy management: `add_policy()`, `remove_policy()`

3. **`SecurityMonitor`** (`zta_agent/core/monitor.py`)
   - Thread-safe in-memory event store (`threading.Lock`)
   - Severity levels: `INFO`, `WARNING`, `ERROR`, `CRITICAL`
   - Events with severity >= WARNING automatically become alerts
   - Pluggable alert handlers via `add_alert_handler(handler_func)`
   - Filtering: `get_events(event_type, severity, start_time, end_time)`

4. **`CredentialStore`** (`zta_agent/core/credential_store.py`)
   - SQLAlchemy ORM backed by SQLite (default: `data/zta.db`)
   - Configurable via `ZTA_DATABASE_URL` environment variable
   - Tracks: `password_hash`, `failed_attempts`, `last_failed_attempt`, `is_locked`, `is_active`, `password_history`

5. **`TokenStore`** (`zta_agent/core/token_store.py`)
   - SQLAlchemy ORM for JWT token persistence and revocation
   - Validates: not revoked + not expired
   - Supports bulk revocation by user identity and/or token type

6. **`PasswordPolicy`** (`zta_agent/core/password_policy.py`)
   - Configurable: `min_length`, `require_uppercase/lowercase/numbers/special`, `max_age_days`, `history_size`
   - Password history enforcement prevents reuse
   - Expiration tracking via `is_password_expired()` and `get_password_age_days()`

### Framework Adapters

All adapters share the same constructor signature:
```python
Adapter(auth_manager: AuthenticationManager, policy_engine: PolicyEngine, security_monitor: SecurityMonitor)
```

**`CrewAIAdapter`** (`zta_agent/integrations/crewai_adapter.py`):
- `validate_agent_action(agent_id, action, token)` — validate an agent performing a typed action on a resource
- `secure_task_execution(task, agent_id, token)` — validate before task execution
- `validate_agent_communication(source_agent, target_agent, message, token)` — validate inter-agent messaging

**`AutoGenAdapter`** (`zta_agent/integrations/autogen_adapter.py`):
- `validate_agent_communication(source_agent, target_agent, message, token)` — validate `send_message` actions
- `secure_message_exchange(message, sender_id, receiver_id, token)` — LLM-powered secure exchange (uses CrewAI + Mixtral internally)

**`OpenAIAgentAdapter`** (`zta_agent/integrations/openai_agent_adapter.py`):
- `validate_agent_creation(agent_config, token)` — validate before agent instantiation
- `validate_tool_execution(tool_name, tool_args, agent_id, token)` — guards against injection patterns
- `validate_agent_handoff(source_agent, target_agent, handoff_context, token)` — validate agent handoffs
- `validate_session_operation(session_id, operation, session_data, token)` — manage session lifecycle
- `validate_guardrail_execution(guardrail_name, input_data, agent_id, token)` — validate guardrails
- `secure_runner_execution(agent_config, user_input, session_id, token)` — full execution validation with input sanitization
- `create_secure_function_tool(func, token)` — wraps a callable with security decorator pattern

### Authentication Providers

Extend `AuthenticationProvider` from `zta_agent/core/auth_providers/base.py`:
- Must implement `validate_credentials(credentials) -> Tuple[bool, str]`
- Must implement `authenticate(credentials) -> Optional[Dict]`
- Returned dict must contain `"identity"` key; may include additional claims merged into JWT

### Security Analysis Engine

**`BehavioralAnalytics`** (`zta_agent/core/security_analysis/behavioral_analytics.py`):
- Isolation Forest for anomaly detection
- LSTM for sequential behavior modeling
- Risk weighting: anomaly (0.4), sequence (0.3), profile (0.3)

**`ThreatHunter`** (`zta_agent/core/security_analysis/threat_hunter.py`):
- MITRE ATT&CK tactic mapping (all 12 tactics)
- IOC feeds: AlienVault OTX, MISP, custom feeds
- YARA/Sigma rule evaluation
- Pluggable via `config/hunting_patterns.json`

**`LLMAnalyzer`** (`zta_agent/core/security_analysis/llm_analyzer.py`):
- Multi-provider: OpenAI (default), Anthropic, Google Vertex AI
- Backup provider fallback chain
- Configurable confidence threshold (default: 0.8) and automated response actions

### Key Architectural Patterns

**Zero Trust Validation Flow:**
```
Framework Action → Adapter → Token Validation → Policy Evaluation → Security Event → Allow/Deny
```

**Authentication Chain:**
```
credentials["provider"] → Provider Lookup → validate_credentials() → authenticate() → generate_token() → {access_token, refresh_token}
```

**Policy Evaluation:**
```
Security Context (Dict) → Priority-sorted Policies → First Match → effect == "allow" ? True : False
                                                    → No Match   → False (default deny)
```

**Policy Context Keys** (used across adapters):
- `action_type`: e.g., `"execute_task"`, `"send_message"`, `"create_agent"`, `"execute_tool"`, `"agent_handoff"`, `"session_operation"`, `"runner_execution"`
- `framework`: `"crewai"`, `"autogen"`, `"openai_agents"`
- `agent_id`, `source_agent`, `target_agent`
- `claims`: The decoded JWT payload from `validate_token()`
- `resource`, `tool_name`, `operation`

### Configuration Management

**`config/policy.yaml`** — The main configuration file. Loaded via `load_config()` which requires `auth`, `policies`, and `logging` sections:

```yaml
auth:
  secret_key: "..."         # JWT signing key — CHANGE IN PRODUCTION
  token_expiry: 3600        # seconds
  refresh_token_expiry: 604800
  max_failed_attempts: 5
  lockout_duration: 300
  password_policy: { ... }
  google: { client_id, client_secret, redirect_uri, scope }
  github: { client_id, client_secret, redirect_uri, scope }
  entra: { client_id, client_secret, tenant_id, redirect_uri, scope }
  certificate: { ca_cert_path, verify_crl, crl_path, allowed_subjects }

logging:
  level: DEBUG
  file: logs/security.log

policies:
  policies:
    - { name, conditions, effect, priority }
```

**Policy priority rules:**
- Higher number = higher priority; evaluated first
- `deny_suspicious_openai_operations` has priority 150 (highest in default config)
- `default_deny` has priority 0 (catch-all)
- First matching policy wins — no further evaluation

**`config/hunting_patterns.json`** — Threat detection patterns for `ThreatHunter`

**`.env`** (copy from `.env.example`) — Required environment variables:
```
TOGETHERAI_API_KEY        # LLM provider (Together.ai) — used by TogetherLLMConfig
OPENAI_API_KEY            # OpenAI API (langgraph_example.py, autogen)
ZTA_GOOGLE_CLIENT_ID      # Google OAuth
ZTA_GOOGLE_CLIENT_SECRET
ZTA_GOOGLE_REDIRECT_URI
ZTA_GITHUB_CLIENT_ID      # GitHub OAuth
ZTA_GITHUB_CLIENT_SECRET
ZTA_GITHUB_REDIRECT_URI
ZTA_ENTRA_CLIENT_ID       # Microsoft Entra ID OAuth
ZTA_ENTRA_CLIENT_SECRET
ZTA_ENTRA_TENANT_ID
ZTA_ENTRA_REDIRECT_URI
ZTA_DATABASE_URL          # Optional; defaults to sqlite:///data/zta.db
```

### Database

- **Default**: SQLite at `data/zta.db` (created automatically)
- **Custom**: Set `ZTA_DATABASE_URL` env var to any SQLAlchemy-compatible connection string
- **Models**: `Credential` (`credentials` table), `Token` (`tokens` table)
- `init_db()` is called on `CredentialStore.__init__()` which runs `Base.metadata.create_all()`

### Initialization

```python
from zta_agent import initialize_agent

# Loads config/policy.yaml by default
components = initialize_agent("config/policy.yaml")

auth_manager    = components["auth_manager"]
policy_engine   = components["policy_engine"]
security_monitor = components["security_monitor"]
crewai_adapter  = components["crewai_adapter"]
autogen_adapter = components["autogen_adapter"]
openai_agent_adapter = components["openai_agent_adapter"]
```

### Tools

**`SecureSearchTool`** (`zta_agent/tools/search_tool.py`):
- CrewAI `BaseTool` subclass wrapping DuckDuckGo search
- Pydantic input schema (`SecureSearchInput`) enforces no extra fields
- Retry with exponential backoff (2x, 4-60s, max 3 attempts)

## Development Guidelines

### Adding New Framework Adapters
1. Create `zta_agent/integrations/<framework>_adapter.py`
2. Constructor takes `(auth_manager, policy_engine, security_monitor)`
3. Each public method must: validate token → build context dict → call `policy_engine.evaluate(context)` → call `security_monitor.record_event(...)` → return bool
4. Set `context["framework"]` to a unique framework identifier
5. Add the new adapter to `initialize_agent()` in `zta_agent/__init__.py`
6. Update `zta_agent/integrations/__init__.py` exports

### Extending Authentication
1. Add provider in `zta_agent/core/auth_providers/`
2. Inherit from `AuthenticationProvider` (`base.py`)
3. Implement `validate_credentials(credentials) -> Tuple[bool, str]`
4. Implement `authenticate(credentials) -> Optional[Dict]` — return dict with `"identity"` key
5. Register in `AuthenticationManager._setup_auth_providers()` with a string key
6. Add config section under `auth:` in `policy.yaml`

### Policy Configuration
- Policies evaluated in descending priority order; **first match wins**
- Effect must be `"allow"` or `"deny"` (case-insensitive)
- Empty `conditions: {}` matches everything — use for default deny at priority 0
- Dot-notation keys traverse nested context dicts (e.g., `"claims.sub"`)
- Available condition operators: `eq`, `ne`, `gt`, `lt`, `gte`, `lte`, `in`, `not_in`, `regex`, `contains`
- `regex` uses `re.match()` (anchors from start); use `^...$` for full-string match
- Test new policies with both allow and deny scenarios in `tests/core/test_policy.py`

### Writing Tests
- Tests use `unittest` with `unittest.mock` (not pytest fixtures), though pytest runs them
- Mock `CredentialStore`, `TokenStore`, `PasswordPolicy`, `SecurityLogger` in auth tests
- Policy tests instantiate `PolicyEngine` directly with inline config dicts
- Follow `tests/core/test_auth.py` pattern for dependency injection via `@patch`
- `pytest.ini_options` in `pyproject.toml`: `testpaths = ["tests"]`, auto-collects `test_*.py`

### Security Considerations
- Never commit real credentials to `config/policy.yaml` — use environment variables
- The `secret_key` in `auth` config signs all JWTs — rotate it if compromised and revoke all tokens
- `OpenAIAgentAdapter._validate_user_input()` blocks inputs > 10,000 chars and known injection patterns
- `OpenAIAgentAdapter._validate_tool_arguments()` checks for file system, SQL, script, and path traversal patterns
- `SecurityMonitor` is in-memory only — events are lost on restart; integrate with persistent storage for production
- Default SQLite DB has no access controls — use a proper database with authentication in production

### LangGraph Integration
- `examples/langgraph_example.py` provides a standalone LangGraph workflow for Zero Trust access decisions
- Uses `StateGraph` with `Analyze` and `Decide` nodes
- Requires `OPENAI_API_KEY` and `langchain`, `langgraph` packages
- Output persisted to `langgraph_agent_output.json`
- This is a standalone example, not yet integrated into the `zta_agent` package adapters

### Key Dependencies
- **Python**: ≥ 3.11
- **Build**: `hatchling`
- **AI/LLM**: `openai`, `anthropic`, `crewai`, `pyautogen`, `langchain*`, `litellm`, `vertexai`
- **Security**: `PyJWT`, `bcrypt`, `cryptography`, `pyOpenSSL`, `passlib`
- **ML/Analytics**: `scikit-learn`, `tensorflow`, `pandas`, `numpy`
- **Threat Intel**: `yara-python`, `pymisp`, `stix2`, `taxii2-client`, `geoip2`
- **Data**: `sqlalchemy`, `pydantic`
- **HTTP**: `requests`, `aiohttp`
- **Testing**: `pytest`, `pytest-cov`, `pytest-asyncio`
- **Linting**: `ruff` (CI only, not in `pyproject.toml` dependencies)
