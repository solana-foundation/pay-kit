"""Boot-time configuration: ``configure`` builder, sub-configs, and singleton.

The public ``configure(**kwargs)`` entry point builds a frozen :class:`Config`,
runs the operator default-resolution, applies the boot-time safety rules
(demo-signer-on-mainnet refusal, public-mainnet-RPC warning), auto-resolves the
MPP HMAC challenge-binding secret when unset, and runs the live-RPC preflight
unless disabled. It then stores the result in a module-level singleton readable
through :func:`config`. ``configure_from`` drives the same builder from
environment variables via pydantic-settings.

Mirrors Ruby ``PayKit::Config`` (``VALID_NETWORKS``, ``PUBLIC_RPC_URLS``,
``deprecation_warning_for`` warn-once) and PHP ``PayKit\\Config``. Deprecated
field/env names route to the new surface and emit a one-time ``DeprecationWarning``
plus a ``logging`` record per key.
"""

from __future__ import annotations

import logging
import os
import warnings
from collections.abc import Mapping
from typing import Annotated, Any, Literal, Self, cast

import pydantic
import pydantic_settings
from pydantic import Strict
from solana_keychain import TransactionSigner

from solana_pay_kit._paycore.network import Network
from solana_pay_kit._paycore.protocol import Protocol
from solana_pay_kit._paycore.stablecoin import Stablecoin
from solana_pay_kit.errors import ConfigurationError, DemoSignerOnMainnetError
from solana_pay_kit.operator import Operator
from solana_pay_kit.price import Price
from solana_pay_kit.signer import Signer, is_demo_signer

__all__ = [
    "Config",
    "PayConfig",
    "X402Config",
    "MppConfig",
    "configure",
    "configure_from",
    "config",
    "reset",
]

logger = logging.getLogger("solana_pay_kit")

_TRUE_VALUES = {"1", "true", "yes", "on"}
_FALSE_VALUES = {"0", "false", "no", "off"}

# Module-level singleton. ``None`` until the first ``configure``/``config`` call.
_config: Config | None = None

# Warn-once memo for deprecated kwarg/field/env names. Keyed by the canonical
# deprecation key so a setter used in a loop logs at most one warning per process
# (mirrors Ruby ``Config.deprecation_warning_for``).
_warned_deprecations: set[str] = set()

# Old kwarg name -> (canonical key, human-readable migration suggestion). Routed
# by the builder before constructing the immutable Config.
_DEPRECATED_KWARGS: dict[str, tuple[str, str]] = {
    "pay_to": (
        "pay_to",
        "use operator=Operator(recipient=...)",
    ),
    "facilitator": (
        "x402.facilitator",
        "this field historically held the Solana RPC URL; use rpc_url instead. "
        "The new x402.facilitator_url is for facilitator delegation only.",
    ),
    "facilitator_secret_key": (
        "x402.facilitator_secret_key",
        "use operator=Operator(signer=Signer.json(...)) or x402=X402Config(signer=...)",
    ),
    "secret": (
        "mpp.secret",
        "use mpp=MppConfig(challenge_binding_secret=...) (matches draft-httpauth-payment-00 spec vocabulary)",
    ),
}


def _deprecation_warning_for(key: str, suggestion: str) -> None:
    """Emit a one-time ``DeprecationWarning`` + log record for a deprecated key."""
    if key in _warned_deprecations:
        return
    _warned_deprecations.add(key)
    message = f"solana_pay_kit: configure({key}=...) is deprecated; {suggestion}"
    warnings.warn(message, DeprecationWarning, stacklevel=3)
    logger.warning(message)


class X402Config(pydantic.BaseModel):
    """x402-protocol knobs: facilitator delegation, scheme, and signer override."""

    model_config = pydantic.ConfigDict(frozen=True, arbitrary_types_allowed=True, extra="forbid")

    max_splits: int = pydantic.Field(default=0, ge=0, le=8, strict=True)
    ata_creation_sponsored: bool = pydantic.Field(default=False, strict=True)
    facilitator_url: str | None = None
    scheme: Literal["exact"] = "exact"
    signer: TransactionSigner | None = None
    #: Message versions the sponsor accepts and advertises on
    #: ``extra.transactionVersions`` (scheme_exact_svm.md §1.5). ``None``
    #: accepts version 0 only and advertises nothing; ``(0, 1)`` also accepts
    #: version 1 (SIMD-0385). Legacy messages are policed as version 0.
    transaction_versions: tuple[int, ...] | None = None

    @pydantic.field_validator("transaction_versions", mode="before")
    @classmethod
    def _validate_transaction_versions(cls, value: object) -> object:
        if value is None:
            return None
        from solana_pay_kit._paycore.txv1 import parse_transaction_versions

        parsed = parse_transaction_versions(
            list(cast("tuple[object, ...]", value)) if isinstance(value, tuple) else value
        )
        if not parsed:
            raise ValueError("transaction_versions must name at least one version")
        return tuple(parsed)

    def is_delegated(self) -> bool:
        """``True`` when a non-empty facilitator URL routes verify/settle off-host."""
        return self.facilitator_url is not None and self.facilitator_url != ""

    def effective_signer(self, operator: Operator) -> TransactionSigner | None:
        """The x402 cosigner: the explicit override or the operator's signer."""
        return self.signer if self.signer is not None else operator.signer


class MppConfig(pydantic.BaseModel):
    """MPP-protocol knobs: realm label, challenge-binding secret, expiry window."""

    model_config = pydantic.ConfigDict(frozen=True, extra="forbid")

    realm: str = "App"
    challenge_binding_secret: str | None = None
    # Strict: reject bool (an int subclass) and float coercion; an expiry window
    # must be a real int. Existing valid int inputs are unaffected.
    expires_in: Annotated[int, Strict()] = 120

    @pydantic.field_validator("expires_in")
    @classmethod
    def _validate_expires_in(cls, value: int) -> int:
        """Reject a non-positive expiry window (the challenge would never be valid)."""
        if value <= 0:
            raise ConfigurationError(f"mpp.expires_in must be a positive number of seconds, got {value}")
        return value

    def with_challenge_binding_secret(self, secret: str) -> MppConfig:
        """Return a copy carrying the resolved HMAC challenge-binding secret."""
        return self.model_copy(update={"challenge_binding_secret": secret})


class PayConfig(pydantic.BaseModel):
    """Host-application Pay settings for configuring a pay-gated route surface.

    This is the dependency-light shape an app can load from TOML/YAML/env before
    installing framework middleware. It intentionally includes app policy fields
    such as ``enabled`` and ``price_usd`` alongside the SDK's boot-time config
    knobs, so integrations do not have to restate supported networks, protocols,
    stablecoins, or signer handling.
    """

    model_config = pydantic.ConfigDict(frozen=True, extra="forbid")

    enabled: bool = False
    network: Network = Network.SOLANA_LOCALNET
    price_usd: str = "0.01"
    recipient: str | None = None
    rpc_url: str | None = None
    signer_env: str | None = "EXO_PAY_SIGNER"
    protocols: tuple[Protocol, ...] = (Protocol.X402, Protocol.MPP)
    stablecoins: tuple[Stablecoin, ...] = (Stablecoin.USDC,)
    preflight: bool = True

    @classmethod
    def from_sources(
        cls,
        mapping: PayConfig | Mapping[str, Any] | None = None,
        *,
        env_prefix: str | None = None,
        environ: Mapping[str, str] | None = None,
        enabled: bool | None = None,
    ) -> Self:
        """Build app-level Pay config from a mapping plus optional env overrides.

        ``env_prefix`` reads names such as ``{prefix}NETWORK``,
        ``{prefix}PROTOCOLS`` and ``{prefix}NO_PREFLIGHT``. ``enabled`` is a
        final explicit override for host apps with a CLI flag like ``--pay``.
        """
        if isinstance(mapping, PayConfig):
            values: dict[str, Any] = mapping.model_dump(mode="python")
        elif mapping is None:
            values = {}
        else:
            values = dict(mapping)

        if env_prefix is not None:
            _apply_pay_config_env(
                values,
                env_prefix=env_prefix,
                environ=os.environ if environ is None else environ,
            )
        if enabled is not None:
            values["enabled"] = enabled
        return cls.model_validate(values)

    @pydantic.field_validator("protocols", mode="before")
    @classmethod
    def _coerce_protocols(cls, value: object) -> object:
        """Accept a single protocol or list; normalize before enum coercion."""
        if value is None:
            return value
        if isinstance(value, Protocol | str):
            return (value,)
        return tuple(value)  # type: ignore[arg-type]

    @pydantic.field_validator("stablecoins", mode="before")
    @classmethod
    def _coerce_stablecoins(cls, value: object) -> object:
        """Accept a single stablecoin or list; normalize before enum coercion."""
        if value is None:
            return value
        if isinstance(value, Stablecoin | str):
            return (value,)
        return tuple(value)  # type: ignore[arg-type]

    def build_config(self, *, preserve_global: bool = False) -> Config:
        """Build a PayKit config without storing it as the global singleton."""
        base = _config if preserve_global else None
        signer = Signer.env(self.signer_env) if self.signer_env else None
        operator = (
            base.operator
            if base is not None and self.recipient is None and signer is None
            else Operator(recipient=self.recipient, signer=signer)
        )
        kwargs: dict[str, Any] = {
            "network": self.network,
            "accept": self.protocols,
            "stablecoins": self.stablecoins,
            "rpc_url": self.rpc_url,
            "operator": operator,
            "preflight": self.preflight,
        }
        if base is not None:
            kwargs["mpp"] = base.mpp
            kwargs["x402"] = base.x402
        return _build_config(**kwargs)

    def configure(self) -> Config:
        """Configure solana-pay-kit using this app-level Pay config."""
        global _config
        _config = self.build_config()
        return _config

    def gate_ref(self) -> Price:
        """Return the default flat-price gate for this Pay config."""
        return Price.usd(self.price_usd)


_PAY_CONFIG_STRING_ENV_FIELDS: dict[str, str] = {
    "network": "NETWORK",
    "price_usd": "PRICE_USD",
    "recipient": "RECIPIENT",
    "rpc_url": "RPC_URL",
    "signer_env": "SIGNER_ENV",
}

_PAY_CONFIG_SEQUENCE_ENV_FIELDS: dict[str, str] = {
    "protocols": "PROTOCOLS",
    "stablecoins": "STABLECOINS",
}


def _apply_pay_config_env(
    values: dict[str, Any],
    *,
    env_prefix: str,
    environ: Mapping[str, str],
) -> None:
    """Merge ``PayConfig`` env overrides into an app config mapping."""
    enabled = environ.get(f"{env_prefix}ENABLED")
    if enabled is not None:
        values["enabled"] = _parse_bool_env(f"{env_prefix}ENABLED", enabled)

    for field_name, env_suffix in _PAY_CONFIG_STRING_ENV_FIELDS.items():
        value = environ.get(f"{env_prefix}{env_suffix}")
        if value is not None:
            values[field_name] = value

    for field_name, env_suffix in _PAY_CONFIG_SEQUENCE_ENV_FIELDS.items():
        value = environ.get(f"{env_prefix}{env_suffix}")
        if value is not None:
            values[field_name] = _csv_tuple(value)

    preflight_raw = environ.get(f"{env_prefix}PREFLIGHT")
    no_preflight_raw = environ.get(f"{env_prefix}NO_PREFLIGHT")
    if preflight_raw is not None and no_preflight_raw is not None:
        raise ConfigurationError(f"solana_pay_kit: set only one of {env_prefix}PREFLIGHT or {env_prefix}NO_PREFLIGHT")

    if preflight_raw is not None:
        values["preflight"] = _parse_bool_env(f"{env_prefix}PREFLIGHT", preflight_raw)

    if no_preflight_raw is not None:
        values["preflight"] = not _parse_bool_env(f"{env_prefix}NO_PREFLIGHT", no_preflight_raw)


def _parse_bool_env(name: str, value: str) -> bool:
    normalized = value.strip().lower()
    if normalized in _TRUE_VALUES:
        return True
    if normalized in _FALSE_VALUES:
        return False
    raise ConfigurationError(f"solana_pay_kit: {name} must be a boolean value")


def _csv_tuple(value: str) -> tuple[str, ...]:
    return tuple(item.strip() for item in value.split(",") if item.strip())


class Config(pydantic.BaseModel):
    """Immutable boot-time configuration; build via :func:`configure`."""

    model_config = pydantic.ConfigDict(frozen=True, arbitrary_types_allowed=True, extra="forbid")

    network: Network = Network.SOLANA_LOCALNET
    accept: tuple[Protocol, ...] = (Protocol.X402, Protocol.MPP)
    stablecoins: tuple[Stablecoin, ...] = (Stablecoin.USDC,)
    rpc_url: str | None = None
    operator: Operator = Operator()
    x402: X402Config = X402Config()
    mpp: MppConfig = MppConfig()
    preflight: bool = True

    @pydantic.field_validator("accept", mode="before")
    @classmethod
    def _coerce_accept(cls, value: object) -> object:
        """Accept a single ``Protocol`` or any iterable; normalise to a tuple."""
        if value is None:
            return value
        if isinstance(value, Protocol | str):
            return (value,)
        return tuple(value)  # type: ignore[arg-type]

    @pydantic.field_validator("stablecoins", mode="before")
    @classmethod
    def _coerce_stablecoins(cls, value: object) -> object:
        """Accept a single ``Stablecoin`` or any iterable; normalise to a tuple."""
        if value is None:
            return value
        if isinstance(value, Stablecoin | str):
            return (value,)
        return tuple(value)  # type: ignore[arg-type]

    @pydantic.field_validator("accept")
    @classmethod
    def _validate_accept(cls, value: tuple[Protocol, ...]) -> tuple[Protocol, ...]:
        """Require a non-empty, de-duplicated accept preference list."""
        if not value:
            raise ConfigurationError("solana_pay_kit: accept must not be empty")
        seen: list[Protocol] = []
        for protocol in value:
            if protocol not in seen:
                seen.append(protocol)
        return tuple(seen)

    @pydantic.field_validator("stablecoins")
    @classmethod
    def _validate_stablecoins(cls, value: tuple[Stablecoin, ...]) -> tuple[Stablecoin, ...]:
        """Require a non-empty, de-duplicated settlement preference list."""
        if not value:
            raise ConfigurationError("solana_pay_kit: stablecoins must not be empty")
        seen: list[Stablecoin] = []
        for coin in value:
            if coin not in seen:
                seen.append(coin)
        return tuple(seen)

    def effective_rpc_url(self) -> str:
        """The active Solana RPC URL: explicit override or the network default."""
        if self.rpc_url is not None and self.rpc_url != "":
            return self.rpc_url
        return self.network.default_rpc_url()

    def effective_recipient(self) -> str:
        """The operator's settlement address, post default-resolution."""
        return self.operator.effective_recipient()

    def effective_x402_signer(self) -> TransactionSigner | None:
        """The x402 cosigner: x402 override falling back to the operator signer."""
        return self.x402.effective_signer(self.operator)

    def using_public_rpc_default(self) -> bool:
        """``True`` when no explicit ``rpc_url`` was set (public RPC in use)."""
        return self.rpc_url is None or self.rpc_url == ""


def _resolve_mpp_secret_if_needed(cfg: Config) -> Config:
    """Auto-resolve the MPP challenge-binding secret when the caller left it unset.

    Mirrors PHP ``Config::__construct`` caveat #4: env -> ./.env -> generate +
    persist. Skipped when preflight is off (tests / read-only deploys) so the
    suite does not leak a generated ``.env`` file. The resolution chain itself
    lives in ``protocols.mpp.SecretResolver``; imported lazily so this layer-C
    module does not hard-depend on the layer-D adapter at import time.
    """
    secret = cfg.mpp.challenge_binding_secret
    if secret is not None and secret != "":
        return cfg
    if not cfg.preflight:
        return cfg

    from solana_pay_kit import preflight  # noqa: I001
    from solana_pay_kit.protocols.mpp import SecretResolver  # noqa: I001

    if preflight.is_disabled_by_env():
        return cfg

    resolved, _source, _persisted = SecretResolver.resolve_mpp_secret()
    return cfg.model_copy(update={"mpp": cfg.mpp.with_challenge_binding_secret(resolved)})


def _enforce_demo_signer_on_mainnet(cfg: Config) -> None:
    """Refuse to boot the shipped demo signer against solana_mainnet.

    Checks both the operator signer and, when x402 is an accepted protocol, the
    x402 cosigner. The x402 adapter signs as the facilitator fee payer with
    ``cfg.x402.effective_signer(cfg.operator)``, which can carry its own
    ``X402Config(signer=Signer.demo())`` override while the operator runs a real
    key. Without the x402 leg the shipped demo public key could still be the
    mainnet facilitator signer, bypassing the documented refusal.
    """
    if cfg.network is not Network.SOLANA_MAINNET:
        return
    signer = cfg.operator.signer
    if signer is not None and is_demo_signer(signer):
        raise DemoSignerOnMainnetError(
            "solana_pay_kit: the package-shipped demo signer "
            f"({signer.pubkey}) refuses to start on solana_mainnet. "
            "Load a real keypair via Signer.file() or Signer.env()."
        )
    if Protocol.X402 in cfg.accept:
        x402_signer = cfg.effective_x402_signer()
        if x402_signer is not None and is_demo_signer(x402_signer):
            raise DemoSignerOnMainnetError(
                "solana_pay_kit: the package-shipped demo signer "
                f"({x402_signer.pubkey}) refuses to start as the x402 facilitator "
                "signer on solana_mainnet. Load a real keypair via "
                "x402=X402Config(signer=Signer.file()/Signer.env()) or operator=Operator(signer=...)."
            )


def _warn_about_public_mainnet_rpc(cfg: Config) -> None:
    """Warn when mainnet silently falls back to the rate-limited public RPC."""
    if cfg.network is not Network.SOLANA_MAINNET:
        return
    if not cfg.using_public_rpc_default():
        return
    logger.warning(
        "solana_pay_kit: network=solana_mainnet uses the public Solana RPC by default. "
        "Public mainnet RPC is rate-limited and unsuitable for production traffic. "
        "Set rpc_url to a dedicated endpoint (Helius, QuickNode, your own validator)."
    )


def _run_preflight(cfg: Config) -> None:
    """Run the live-RPC boot preflight unless disabled by kwarg or env (caveat #3)."""
    if not cfg.preflight:
        return
    from solana_pay_kit import preflight

    if preflight.is_disabled_by_env():
        return
    preflight.run(cfg)


def _apply_deprecated_kwargs(kwargs: dict[str, Any]) -> None:
    """Route deprecated kwarg names onto the new surface, warning once per key.

    Mutates ``kwargs`` in place: pops each legacy key, emits its deprecation
    warning, and folds the value into the modern ``operator`` / ``rpc_url`` /
    ``mpp`` / ``x402`` shape without clobbering an explicit modern value.
    """
    if "pay_to" in kwargs:
        key, suggestion = _DEPRECATED_KWARGS["pay_to"]
        _deprecation_warning_for(key, suggestion)
        pay_to = kwargs.pop("pay_to")
        if "operator" not in kwargs and pay_to is not None and pay_to != "":
            kwargs["operator"] = Operator(recipient=pay_to)

    if "facilitator" in kwargs:
        key, suggestion = _DEPRECATED_KWARGS["facilitator"]
        _deprecation_warning_for(key, suggestion)
        facilitator = kwargs.pop("facilitator")
        if "rpc_url" not in kwargs and facilitator is not None and facilitator != "":
            kwargs["rpc_url"] = facilitator

    if "facilitator_secret_key" in kwargs:
        key, suggestion = _DEPRECATED_KWARGS["facilitator_secret_key"]
        _deprecation_warning_for(key, suggestion)
        raw = kwargs.pop("facilitator_secret_key")
        # The legacy field used "[]" / "" as a "boot without a real signer"
        # sentinel (mpp-only demos). The modern operator default is the demo
        # signer, so an empty literal is a no-op rather than a parse failure.
        stripped = raw.strip() if isinstance(raw, str) else raw
        if "operator" not in kwargs and raw is not None and stripped not in ("", "[]"):
            from solana_pay_kit.signer import Signer

            kwargs["operator"] = Operator(signer=Signer.json(raw))

    if "secret" in kwargs:
        key, suggestion = _DEPRECATED_KWARGS["secret"]
        _deprecation_warning_for(key, suggestion)
        secret = kwargs.pop("secret")
        if "mpp" not in kwargs and secret is not None and secret != "":
            kwargs["mpp"] = MppConfig(challenge_binding_secret=secret)


def _build_config(**kwargs: Any) -> Config:
    """Construct, default-resolve, validate, and finalize an immutable Config."""
    _apply_deprecated_kwargs(kwargs)

    operator = kwargs.pop("operator", None)
    if operator is None:
        operator = Operator()
    elif not isinstance(operator, Operator):
        raise ConfigurationError(
            f"solana_pay_kit: operator must be a solana_pay_kit.Operator, got {type(operator).__name__}"
        )
    resolved_operator = operator.with_defaults()

    cfg = Config(operator=resolved_operator, **kwargs)

    _enforce_demo_signer_on_mainnet(cfg)
    _warn_about_public_mainnet_rpc(cfg)
    cfg = _resolve_mpp_secret_if_needed(cfg)
    _run_preflight(cfg)
    return cfg


def configure(**kwargs: Any) -> Config:
    """Build the global config, run boot safety checks, and store the singleton.

    Accepts the modern surface (``network``, ``accept``, ``stablecoins``,
    ``rpc_url``, ``operator``, ``x402``, ``mpp``, ``preflight``) plus one-release
    deprecation shims (``pay_to``, ``facilitator``, ``facilitator_secret_key``,
    ``secret``) that warn once and route onto the modern fields. Returns the
    frozen :class:`Config`, also readable via :func:`config`.
    """
    global _config
    cfg = _build_config(**kwargs)
    _config = cfg
    return cfg


class _Settings(pydantic_settings.BaseSettings):
    """Environment-driven view of the modern Config scalar knobs."""

    model_config = pydantic_settings.SettingsConfigDict(
        env_prefix="PAY_KIT_",
        extra="ignore",
        case_sensitive=False,
    )

    network: Network | None = None
    rpc_url: str | None = None
    accept: tuple[Protocol, ...] | None = None
    stablecoins: tuple[Stablecoin, ...] | None = None
    preflight: bool | None = None
    mpp_realm: str | None = None
    mpp_challenge_binding_secret: str | None = None
    mpp_expires_in: int | None = None
    x402_facilitator_url: str | None = None


def configure_from(env_prefix: str = "PAY_KIT_") -> Config:
    """Build and store the global config from ``{env_prefix}``-prefixed env vars.

    Reads scalar knobs (network, rpc_url, accept, stablecoins, preflight) and the
    nested ``MPP_*`` / ``X402_*`` overrides via pydantic-settings, then funnels
    them through :func:`configure` so the same validation and boot checks apply.
    """
    settings = _Settings(_env_prefix=env_prefix)  # type: ignore[call-arg]

    kwargs: dict[str, Any] = {}
    if settings.network is not None:
        kwargs["network"] = settings.network
    if settings.rpc_url is not None:
        kwargs["rpc_url"] = settings.rpc_url
    if settings.accept is not None:
        kwargs["accept"] = settings.accept
    if settings.stablecoins is not None:
        kwargs["stablecoins"] = settings.stablecoins
    if settings.preflight is not None:
        kwargs["preflight"] = settings.preflight

    mpp_updates: dict[str, Any] = {}
    if settings.mpp_realm is not None:
        mpp_updates["realm"] = settings.mpp_realm
    if settings.mpp_challenge_binding_secret is not None:
        mpp_updates["challenge_binding_secret"] = settings.mpp_challenge_binding_secret
    if settings.mpp_expires_in is not None:
        mpp_updates["expires_in"] = settings.mpp_expires_in
    if mpp_updates:
        kwargs["mpp"] = MppConfig(**mpp_updates)

    if settings.x402_facilitator_url is not None:
        kwargs["x402"] = X402Config(facilitator_url=settings.x402_facilitator_url)

    return configure(**kwargs)


def config() -> Config:
    """Return the global config, lazily constructing the zero-config default once."""
    global _config
    if _config is None:
        _config = _build_config()
    return _config


def reset() -> None:
    """Drop the global config and the deprecation warn-once memo (test hook)."""
    global _config
    _config = None
    _warned_deprecations.clear()
