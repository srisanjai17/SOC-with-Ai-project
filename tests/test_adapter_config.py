import os
import sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

"""Tests for the Adapter Config Manager — runtime credential management."""

import sys


def run_adapter_config_tests():
    from src.integration.config_manager import AdapterConfigManager, _mask_secret

    passed = 0
    failed = 0
    total = 0

    def check(name, condition):
        nonlocal passed, failed, total
        total += 1
        if condition:
            passed += 1
            print(f"  PASS: {name}")
        else:
            failed += 1
            print(f"  FAIL: {name}")

    #  Test 1: Secret masking 
    print("\n--- Secret Masking ---")
    check("Empty string masked", _mask_secret("") == "")
    check("Short secret masked", _mask_secret("abc") == "***")
    check("Long secret preserves first/last 3", _mask_secret("my-secret-token-12345") == "my-***************345")
    check("8-char secret masked", _mask_secret("12345678") == "********")  # len <= 8

    #  Test 2: Initialize 
    print("\n--- Initialization ---")
    mgr = AdapterConfigManager()
    adapters = mgr.initialize_adapters()
    check("3 adapters created", len(adapters) == 3)
    check("Splunk adapter", "splunk" in adapters)
    check("ELK adapter", "elk" in adapters)
    check("XSOAR adapter", "xsoar" in adapters)

    #  Test 3: Default configs 
    print("\n--- Default Configs ---")
    configs = mgr.get_all_configs()
    check("3 configs", len(configs) == 3)
    check("Splunk not configured (no token)", not configs["splunk"]["configured"])
    check("ELK configured (has default URL)", configs["elk"]["configured"])
    check("XSOAR not configured (no key)", not configs["xsoar"]["configured"])

    # Verify field structure
    splunk_fields = configs["splunk"]["fields"]
    check("Splunk has splunk_url field", "splunk_url" in splunk_fields)
    check("Splunk has hec_token field", "hec_token" in splunk_fields)
    check("Splunk URL has type=url", splunk_fields["splunk_url"]["type"] == "url")
    check("Splunk token has type=secret", splunk_fields["hec_token"]["type"] == "secret")

    #  Test 4: Get single config 
    print("\n--- Single Config ---")
    elk = mgr.get_config("elk")
    check("ELK config returned", elk is not None)
    check("ELK display name", elk["display_name"] == "ELK / Elasticsearch")
    check("ELK URL value", elk["fields"]["elasticsearch_url"]["value"] == "http://localhost:9200")

    unknown = mgr.get_config("unknown")
    check("Unknown adapter returns None", unknown is None)

    #  Test 5: Update config 
    print("\n--- Update Config ---")
    result = mgr.update_config("splunk", {
        "splunk_url": "https://splunk.prod:8088",
        "hec_token": "my-secret-hec-token-xyz",
    })
    check("Updated 2 fields", len(result["updated_fields"]) == 2)
    check("Has timestamp", result["timestamp"] is not None)

    # Verify the update
    config = mgr.get_config("splunk")
    check("URL updated", config["fields"]["splunk_url"]["value"] == "https://splunk.prod:8088")
    check("Token masked", config["fields"]["hec_token"]["value"] != "my-secret-hec-token-xyz")
    check("Token starts with 'my'", config["fields"]["hec_token"]["value"].startswith("my"))
    check("Splunk now configured", config["configured"])

    #  Test 6: Adapter re-instantiation 
    print("\n--- Adapter Re-instantiation ---")
    splunk_adapter = mgr.get_adapter("splunk")
    check("Adapter exists", splunk_adapter is not None)
    check("Adapter URL updated", splunk_adapter.url == "https://splunk.prod:8088")
    check("Adapter token updated", splunk_adapter.token == "my-secret-hec-token-xyz")

    #  Test 7: Partial update 
    print("\n--- Partial Update ---")
    mgr.update_config("splunk", {"index": "custom_index"})
    config = mgr.get_config("splunk")
    check("Index updated", config["fields"]["index"]["value"] == "custom_index")
    check("URL unchanged", config["fields"]["splunk_url"]["value"] == "https://splunk.prod:8088")

    #  Test 8: Update unknown adapter 
    print("\n--- Unknown Adapter Update ---")
    result = mgr.update_config("unknown", {"key": "val"})
    check("Returns error", "error" in result)

    #  Test 9: Connection status 
    print("\n--- Connection Status ---")
    status = mgr.get_connection_status()
    check("3 statuses", len(status) == 3)
    check("Splunk configured", status["splunk"]["configured"])
    check("Has display_name", "display_name" in status["splunk"])
    check("Has last_updated", status["splunk"]["last_updated"] is not None)

    #  Test 10: Test connection 
    print("\n--- Test Connection ---")
    result = mgr.test_connection("splunk")
    check("Returns success field", "success" in result)
    check("Returns message", "message" in result)
    check("Returns timestamp", "timestamp" in result)
    check("Returns config", "config" in result)
    # Connection will fail (no real Splunk), but the API works
    check("Connection failed (expected)", result["success"] is False)

    #  Test 11: History 
    print("\n--- History ---")
    history = mgr.get_history()
    check("History has entries", len(history) > 0)
    check("Entry has timestamp", "timestamp" in history[0])
    check("Entry has adapter", "adapter" in history[0])
    check("Entry has field", "field" in history[0])
    check("Entry has old/new value", "old_value" in history[0] and "new_value" in history[0])

    # Check secret masking in history
    token_entries = [h for h in history if h["field"] == "hec_token"]
    if token_entries:
        check("Token masked in history", "*" in token_entries[0]["new_value"])

    #  Test 12: Reset 
    print("\n--- Reset ---")
    result = mgr.reset_config("splunk")
    check("Reset success", result.get("message") == "Reset to defaults")
    config = mgr.get_config("splunk")
    check("URL reset to default", config["fields"]["splunk_url"]["value"] == "https://localhost:8088")
    check("Token cleared", config["fields"]["hec_token"]["value"] == "")
    check("No longer configured", not config["configured"])

    # Adapter re-instantiated
    splunk_adapter = mgr.get_adapter("splunk")
    check("Adapter URL reset", splunk_adapter.url == "https://localhost:8088")
    check("Adapter token cleared", splunk_adapter.token == "")

    # Unknown adapter reset
    result = mgr.reset_config("unknown")
    check("Unknown reset returns error", "error" in result)

    #  Test 13: Field metadata 
    print("\n--- Field Metadata ---")
    config = mgr.get_config("splunk")
    url_field = config["fields"]["splunk_url"]
    check("URL has label", url_field["label"] == "Splunk URL")
    check("URL is required", url_field["required"] is True)
    check("URL has configured flag", "configured" in url_field)

    index_field = config["fields"]["index"]
    check("Index not required", index_field["required"] is False)

    #  Test 14: Update ELK and test adapter 
    print("\n--- ELK Update and Adapter ---")
    mgr.update_config("elk", {
        "elasticsearch_url": "http://elk.prod:9200",
        "api_key": "ak_abc123def456ghi",
    })
    elk_adapter = mgr.get_adapter("elk")
    check("ELK adapter URL updated", elk_adapter.url == "http://elk.prod:9200")
    check("ELK adapter key set", elk_adapter.api_key == "ak_abc123def456ghi")

    # Verify key is masked in config
    config = mgr.get_config("elk")
    check("ELK key masked", "*" in config["fields"]["api_key"]["value"])

    #  Test 15: Update XSOAR 
    print("\n--- XSOAR Update ---")
    mgr.update_config("xsoar", {
        "xsoar_url": "https://xsoar.company.com:443",
        "api_key": "xsoar-api-key-abc",
        "incident_type": "AI SOC Alert",
    })
    xsoar_adapter = mgr.get_adapter("xsoar")
    check("XSOAR URL updated", xsoar_adapter.url == "https://xsoar.company.com:443")
    check("XSOAR key set", xsoar_adapter.api_key == "xsoar-api-key-abc")
    check("XSOAR incident type set", xsoar_adapter.incident_type == "AI SOC Alert")

    config = mgr.get_config("xsoar")
    check("XSOAR now configured", config["configured"])

    #  Test 16: History limit 
    print("\n--- History Limit ---")
    full_history = mgr.get_history(limit=2)
    check("History limited to 2", len(full_history) == 2)

    #  Test 17: Health check via adapter 
    print("\n--- Adapter Health Check ---")
    health = mgr.get_adapter("splunk").health_check()
    check("Health has adapter name", health["adapter"] == "splunk")
    check("Health has connected", "connected" in health)
    check("Health has url", "url" in health)

    #  Summary 
    print(f"\n{'='*50}")
    print(f"  Adapter Config Tests: {passed}/{total} passed, {failed} failed")
    print(f"{'='*50}")
    return failed == 0


if __name__ == "__main__":
    success = run_adapter_config_tests()
    sys.exit(0 if success else 1)
