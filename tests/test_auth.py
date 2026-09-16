"""Tests for the authentication module."""

import sys
import time

sys.path.insert(0, ".")

from src.api.auth import (
    AuthManager, User, APIKey, Session, Role, PERMISSIONS,
    _hash_password, _generate_key, _hash_key,
)


def test_password_hashing():
    """Password hashing is deterministic with same salt."""
    salt = "abc123"
    h1 = _hash_password("test", salt)
    h2 = _hash_password("test", salt)
    h3 = _hash_password("other", salt)
    assert h1 == h2, "Same password+salt should produce same hash"
    assert h1 != h3, "Different passwords should produce different hashes"
    assert len(h1) == 64, "SHA-256 hex digest should be 64 chars"
    print("  PASS: password hashing")


def test_api_key_generation():
    """API keys have correct format and are unique."""
    k1 = _generate_key()
    k2 = _generate_key()
    assert k1.startswith("sk_live_"), f"Key should start with sk_live_, got {k1[:20]}"
    assert k1 != k2, "Two keys should be different"
    assert len(k1) > 20, "Key should be sufficiently long"
    print("  PASS: API key generation")


def test_key_hashing():
    """Key hashing is consistent."""
    key = _generate_key()
    h1 = _hash_key(key)
    h2 = _hash_key(key)
    assert h1 == h2
    assert len(h1) == 64
    print("  PASS: key hashing")


def test_auth_manager_bootstrap():
    """AuthManager creates default admin and API key."""
    am = AuthManager()
    assert len(am._users) == 1, "Should have 1 default user"
    admin = list(am._users.values())[0]
    assert admin.username == "admin"
    assert admin.role == Role.ADMIN
    bootstrap_key = am.get_bootstrap_key()
    assert bootstrap_key.startswith("sk_live_")
    print("  PASS: bootstrap defaults")


def test_create_user():
    """User creation works with valid inputs."""
    am = AuthManager()
    user, err = am.create_user("analyst1", "pass123", "Analyst One", Role.ANALYST)
    assert user is not None, f"Should create user, got error: {err}"
    assert err is None
    assert user.username == "analyst1"
    assert user.display_name == "Analyst One"
    assert user.role == Role.ANALYST
    assert user.is_active is True
    assert len(am._users) == 2  # admin + analyst1
    print("  PASS: create user")


def test_create_user_duplicate():
    """Duplicate username is rejected."""
    am = AuthManager()
    am.create_user("test", "pass123")
    user2, err = am.create_user("test", "pass456")
    assert user2 is None
    assert "already exists" in err
    print("  PASS: duplicate username rejected")


def test_create_user_short_username():
    """Short username is rejected."""
    am = AuthManager()
    user, err = am.create_user("ab", "pass123")
    assert user is None
    assert "at least 3" in err
    print("  PASS: short username rejected")


def test_create_user_short_password():
    """Short password is rejected."""
    am = AuthManager()
    user, err = am.create_user("validname", "12345")
    assert user is None
    assert "at least 6" in err
    print("  PASS: short password rejected")


def test_authenticate_user():
    """Valid credentials authenticate successfully."""
    am = AuthManager()
    am.create_user("test", "mypassword")
    user = am.authenticate_user("test", "mypassword")
    assert user is not None
    assert user.username == "test"
    assert user.last_login is not None
    print("  PASS: authenticate user")


def test_authenticate_wrong_password():
    """Wrong password is rejected."""
    am = AuthManager()
    am.create_user("test", "mypassword")
    user = am.authenticate_user("test", "wrongpassword")
    assert user is None
    print("  PASS: wrong password rejected")


def test_authenticate_unknown_user():
    """Unknown username is rejected."""
    am = AuthManager()
    user = am.authenticate_user("nobody", "pass")
    assert user is None
    print("  PASS: unknown user rejected")


def test_authenticate_inactive_user():
    """Inactive user cannot authenticate."""
    am = AuthManager()
    user, _ = am.create_user("test", "password")
    am.deactivate_user(user.user_id)
    authed = am.authenticate_user("test", "password")
    assert authed is None
    print("  PASS: inactive user rejected")


def test_deactivate_user():
    """User deactivation works."""
    am = AuthManager()
    user, _ = am.create_user("test", "password")
    assert am.deactivate_user(user.user_id) is True
    u = am.get_user(user.user_id)
    assert u.is_active is False
    # Non-existent user
    assert am.deactivate_user("nope") is False
    print("  PASS: deactivate user")


def test_list_users():
    """List users returns correct format."""
    am = AuthManager()
    am.create_user("usr1", "pass1234")
    am.create_user("usr2", "pass5678")
    users = am.list_users()
    assert len(users) == 3  # admin + u1 + u2
    usernames = [u["username"] for u in users]
    assert "admin" in usernames
    assert "usr1" in usernames
    assert "usr2" in usernames
    # Check structure
    for u in users:
        assert "user_id" in u
        assert "role" in u
        assert "is_active" in u
    print("  PASS: list users")


def test_create_api_key():
    """API key creation works."""
    am = AuthManager()
    user, _ = am.create_user("test", "password")
    raw, key_obj, err = am.create_api_key(user.user_id, "Test key")
    assert raw is not None
    assert err is None
    assert key_obj.prefix.endswith("...")
    assert key_obj.label == "Test key"
    assert key_obj.user_id == user.user_id
    assert key_obj.role == Role.ANALYST
    print("  PASS: create API key")


def test_create_api_key_bad_user():
    """API key creation fails for non-existent user."""
    am = AuthManager()
    raw, obj, err = am.create_api_key("nobody", "key")
    assert raw is None
    assert "not found" in err
    print("  PASS: API key for bad user rejected")


def test_validate_api_key():
    """Valid API key validates correctly."""
    am = AuthManager()
    user, _ = am.create_user("test", "password")
    raw, _, _ = am.create_api_key(user.user_id, "key")
    validated = am.validate_api_key(raw)
    assert validated is not None
    assert validated.last_used is not None
    print("  PASS: validate API key")


def test_validate_invalid_api_key():
    """Invalid API key is rejected."""
    am = AuthManager()
    validated = am.validate_api_key("soc_invalid000000000000000000000000")
    assert validated is None
    print("  PASS: invalid API key rejected")


def test_revoke_api_key():
    """Revoked API key no longer validates."""
    am = AuthManager()
    user, _ = am.create_user("test", "password")
    raw, key_obj, _ = am.create_api_key(user.user_id)
    assert am.validate_api_key(raw) is not None
    assert am.revoke_api_key(key_obj.key_id) is True
    assert am.validate_api_key(raw) is None
    # Non-existent key
    assert am.revoke_api_key("nope") is False
    print("  PASS: revoke API key")


def test_list_api_keys():
    """List API keys returns correct data."""
    am = AuthManager()
    user, _ = am.create_user("test", "password")
    am.create_api_key(user.user_id, "Key 1")
    am.create_api_key(user.user_id, "Key 2")
    keys = am.list_api_keys(user.user_id)
    assert len(keys) == 2
    labels = [k["label"] for k in keys]
    assert "Key 1" in labels
    assert "Key 2" in labels
    # All keys (admin sees everything)
    all_keys = am.list_api_keys()
    assert len(all_keys) >= 2
    print("  PASS: list API keys")


def test_session_create_and_validate():
    """Session creation and validation works."""
    am = AuthManager()
    user, _ = am.create_user("test", "password")
    session = am.create_session(user, "127.0.0.1")
    assert session.session_id
    assert session.user_id == user.user_id
    assert session.role == Role.ANALYST
    assert session.expires_at > time.time()
    validated = am.validate_session(session.session_id)
    assert validated is not None
    print("  PASS: session create and validate")


def test_session_expiry():
    """Expired session is rejected."""
    am = AuthManager()
    user, _ = am.create_user("test", "password")
    session = am.create_session(user)
    session.expires_at = time.time() - 1  # Expired
    validated = am.validate_session(session.session_id)
    assert validated is None
    assert session.session_id not in am._sessions
    print("  PASS: session expiry")


def test_session_destroy():
    """Session destruction works."""
    am = AuthManager()
    user, _ = am.create_user("test", "password")
    session = am.create_session(user)
    assert am.destroy_session(session.session_id) is True
    assert am.validate_session(session.session_id) is None
    assert am.destroy_session("nope") is False
    print("  PASS: session destroy")


def test_permissions_matrix():
    """Permission matrix is correct."""
    am = AuthManager()
    # Admin
    admin = {"role": Role.ADMIN}
    assert am.has_permission(admin, "read")
    assert am.has_permission(admin, "write")
    assert am.has_permission(admin, "feedback")
    assert am.has_permission(admin, "manage_users")
    assert am.has_permission(admin, "configure")
    # Analyst
    analyst = {"role": Role.ANALYST}
    assert am.has_permission(analyst, "read")
    assert am.has_permission(analyst, "write")
    assert am.has_permission(analyst, "feedback")
    assert not am.has_permission(analyst, "manage_users")
    # Viewer
    viewer = {"role": Role.VIEWER}
    assert am.has_permission(viewer, "read")
    assert not am.has_permission(viewer, "write")
    assert not am.has_permission(viewer, "feedback")
    assert not am.has_permission(viewer, "manage_users")
    # No auth
    assert not am.has_permission(None, "read")
    assert not am.has_permission({}, "read")
    print("  PASS: permissions matrix")


def test_authenticate_request_api_key():
    """Request authentication via API key works."""
    am = AuthManager()
    user, _ = am.create_user("test", "pass123", role=Role.ANALYST)
    raw, _, _ = am.create_api_key(user.user_id)

    class FakeRequest:
        def __init__(self, auth_header="", cookie=""):
            self.headers = {"Authorization": auth_header} if auth_header else {}
            self.cookies = {"soc_session": cookie} if cookie else {}
            self.client = type("C", (), {"host": "127.0.0.1"})()

    req = FakeRequest(auth_header=f"Bearer {raw}")
    ctx = am.authenticate_request(req)
    assert ctx is not None
    assert ctx["method"] == "api_key"
    assert ctx["username"] == "test"
    print("  PASS: authenticate request via API key")


def test_authenticate_request_session():
    """Request authentication via session cookie works."""
    am = AuthManager()
    user, _ = am.create_user("test", "pass123")
    session = am.create_session(user)

    class FakeRequest:
        def __init__(self, cookie=""):
            self.headers = {}
            self.cookies = {"soc_session": cookie} if cookie else {}
            self.client = type("C", (), {"host": "127.0.0.1"})()

    req = FakeRequest(cookie=session.session_id)
    ctx = am.authenticate_request(req)
    assert ctx is not None
    assert ctx["method"] == "session"
    print("  PASS: authenticate request via session")


def test_authenticate_request_none():
    """Unauthenticated request returns None."""
    am = AuthManager()

    class FakeRequest:
        headers = {}
        cookies = {}
        client = type("C", (), {"host": "127.0.0.1"})()

    ctx = am.authenticate_request(FakeRequest())
    assert ctx is None
    print("  PASS: unauthenticated request")


def run_all_tests():
    tests = [
        test_password_hashing,
        test_api_key_generation,
        test_key_hashing,
        test_auth_manager_bootstrap,
        test_create_user,
        test_create_user_duplicate,
        test_create_user_short_username,
        test_create_user_short_password,
        test_authenticate_user,
        test_authenticate_wrong_password,
        test_authenticate_unknown_user,
        test_authenticate_inactive_user,
        test_deactivate_user,
        test_list_users,
        test_create_api_key,
        test_create_api_key_bad_user,
        test_validate_api_key,
        test_validate_invalid_api_key,
        test_revoke_api_key,
        test_list_api_keys,
        test_session_create_and_validate,
        test_session_expiry,
        test_session_destroy,
        test_permissions_matrix,
        test_authenticate_request_api_key,
        test_authenticate_request_session,
        test_authenticate_request_none,
    ]

    passed = 0
    failed = 0
    for test in tests:
        try:
            test()
            passed += 1
        except AssertionError as e:
            print(f"  FAIL: {test.__name__}: {e}")
            failed += 1
        except Exception as e:
            print(f"  ERROR: {test.__name__}: {e}")
            failed += 1

    print(f"\n  Results: {passed}/{passed + failed} passed, {failed} failed")
    return failed == 0


if __name__ == "__main__":
    print("\n=== Authentication Tests ===\n")
    success = run_all_tests()
    print(f"\n{'ALL TESTS PASSED' if success else 'SOME TESTS FAILED'}\n")
    sys.exit(0 if success else 1)
