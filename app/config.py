from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    app_name: str = "AntiScam UZ"
    debug: bool = True
    gemini_api_key: str = ""
    gemini_model: str = ""
    gemini_embedding_model: str = ""
    telegram_bot_token: str = ""

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")


settings = Settings()
