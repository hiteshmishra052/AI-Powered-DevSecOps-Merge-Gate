from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    MIN_COVERAGE: float = 70.0
    MAX_DUPLICATION: float = 25.0
    MAX_CRITICAL_BUGS: int = 5
    MAX_HIGH_SBOM: int = 5

    class Config:
        env_file = ".env"


settings = Settings()
