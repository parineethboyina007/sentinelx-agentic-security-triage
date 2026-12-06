"""Environment-based configuration. Secrets only ever come from the environment."""
from functools import lru_cache
from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

BASE_DIR = Path(__file__).resolve().parent.parent


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=(".env", "../.env"), extra="ignore", env_prefix="SENTINELX_", populate_by_name=True)

    anthropic_api_key: str | None = Field(default=None, validation_alias="ANTHROPIC_API_KEY", repr=False)
    virustotal_api_key: str | None = Field(default=None, validation_alias="VIRUSTOTAL_API_KEY", repr=False)
    anthropic_model: str = Field(default="claude-sonnet-4-5", validation_alias="ANTHROPIC_MODEL")

    database_url: str = f"sqlite:///{BASE_DIR / 'sentinelx.db'}"
    datasets_dir: Path = BASE_DIR / "datasets"

    # Agent loop bounds
    max_iterations: int = Field(default=10, ge=1, le=40)
    max_execution_seconds: float = Field(default=90.0, gt=0)
    max_token_budget: int = Field(default=60_000, ge=1_000)
    tool_timeout_seconds: float = Field(default=15.0, gt=0)

    # LLM reliability
    llm_timeout_seconds: float = 45.0
    llm_max_retries: int = 3
    llm_backoff_base_seconds: float = 1.0
    llm_max_output_tokens: int = 1500

    # Request limits
    max_request_bytes: int = 256 * 1024

    # Estimated pricing, USD per million tokens (configurable; estimates only)
    price_input_per_mtok: float = 3.0
    price_output_per_mtok: float = 15.0

    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173"
    log_level: str = "INFO"

    @property
    def anthropic_key(self) -> str | None:
        k = (self.anthropic_api_key or "").strip()
        return k or None

    @property
    def llm_enabled(self) -> bool:
        return self.anthropic_key is not None

    def config_problems(self) -> list[str]:
        """Safe, secret-free descriptions of configuration problems."""
        problems: list[str] = []
        raw = self.anthropic_api_key or ""
        if raw.strip():
            if raw != raw.strip():
                problems.append("ANTHROPIC_API_KEY has leading/trailing whitespace (it was trimmed).")
            if not raw.strip().startswith("sk-ant-"):
                problems.append("ANTHROPIC_API_KEY does not have the expected 'sk-ant-' prefix; the provider will probably reject it.")
            if not self.anthropic_model.strip():
                problems.append("ANTHROPIC_MODEL is empty.")
        elif self.anthropic_api_key is not None and raw != "":
            problems.append("ANTHROPIC_API_KEY is set but blank.")
        if self.price_input_per_mtok < 0 or self.price_output_per_mtok < 0:
            problems.append("Token price estimates must be non-negative.")
        return problems

    @property
    def virustotal_enabled(self) -> bool:
        return bool((self.virustotal_api_key or "").strip())


@lru_cache
def get_settings() -> Settings:
    return Settings()
