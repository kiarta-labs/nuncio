"""is_unexpanded_placeholder: a field whose whole value is a template
variable the sender left unexpanded (e.g. `{container_name}` on a rule that
does not select that column) must be treated as absent."""
import pytest

from nuncio.model import is_unexpanded_placeholder


@pytest.mark.parametrize("value", ["{a}", "{alert_name}", "{message:200}", " {x} ",
                                   "{group.label}", "{_x}"])
def test_placeholders_detected(value):
    assert is_unexpanded_placeholder(value) is True


@pytest.mark.parametrize("value", ["{a} b", "x{a}", "{}", "{1a}", "{a:b}", '{"k":1}',
                                   "plain", "", "{a}{b}", "{a:}", None, 7, ["{a}"],
                                   {"a": 1}])
def test_non_placeholders(value):
    assert is_unexpanded_placeholder(value) is False
