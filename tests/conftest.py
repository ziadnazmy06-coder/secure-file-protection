import pytest
from Crypto.PublicKey import RSA


@pytest.fixture(scope="session")
def alice_sig():
    """Alice signs packages."""
    return RSA.generate(2048)


@pytest.fixture(scope="session")
def bob_enc():
    """Bob receives packages."""
    return RSA.generate(2048)


@pytest.fixture(scope="session")
def mallory():
    """An attacker with her own key pair."""
    return RSA.generate(2048)
