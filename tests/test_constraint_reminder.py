"""Tests for constraint reminder injection in tool_call_manager."""

import pytest
from unittest.mock import AsyncMock, MagicMock


class TestConstraintReminder:
    """Verify that constraint reminders are added to tool call results."""

    @pytest.mark.asyncio
    async def test_handle_tool_calls_reminder_when_constraints_set(self):
        from vulnclaw.agent.tool_call_manager import handle_tool_calls
        from vulnclaw.agent.context import TaskConstraints

        agent = MagicMock()
        agent.session_state = MagicMock()
        constraints = TaskConstraints(allowed_actions=["recon"])
        agent.session_state.task_constraints = constraints

        # Mock message with tool calls
        class FakeToolCall:
            def __init__(self, name, arguments):
                self.function = MagicMock()
                self.function.name = name
                self.function.arguments = arguments

        class FakeMessage:
            def __init__(self):
                self.tool_calls = [FakeToolCall("nmap_scan", '{"target":"example.com"}')]

        message = FakeMessage()

        # Mock _execute_mcp_tool
        async def fake_execute(tool_name, args):
            return "scan complete"
        agent._execute_mcp_tool = fake_execute

        result = await handle_tool_calls(agent, message)
        assert "[约束提醒]" in result
        assert "允许动作" in result

    @pytest.mark.asyncio
    async def test_handle_tool_calls_no_reminder_when_no_constraints(self):
        from vulnclaw.agent.tool_call_manager import handle_tool_calls
        from vulnclaw.agent.context import TaskConstraints

        agent = MagicMock()
        agent.session_state = MagicMock()
        agent.session_state.task_constraints = TaskConstraints()  # empty

        class FakeToolCall:
            def __init__(self):
                self.function = MagicMock()
                self.function.name = "nmap_scan"
                self.function.arguments = '{"target":"example.com"}'

        class FakeMessage:
            def __init__(self):
                self.tool_calls = [FakeToolCall()]

        message = FakeMessage()

        async def fake_execute(tool_name, args):
            return "scan complete"
        agent._execute_mcp_tool = fake_execute

        result = await handle_tool_calls(agent, message)
        assert "[约束提醒]" not in result

    @pytest.mark.asyncio
    async def test_handle_tool_calls_with_results_reminder(self):
        from vulnclaw.agent.tool_call_manager import handle_tool_calls_with_results
        from vulnclaw.agent.context import TaskConstraints

        agent = MagicMock()
        agent.session_state = MagicMock()
        constraints = TaskConstraints(allowed_actions=["recon"], blocked_ports=[8080])
        agent.session_state.task_constraints = constraints

        class FakeToolCall:
            def __init__(self):
                self.function = MagicMock()
                self.function.name = "nmap_scan"
                self.function.arguments = '{"target":"example.com"}'
                self.id = "call_1"

        class FakeMessage:
            def __init__(self):
                self.tool_calls = [FakeToolCall()]

        message = FakeMessage()

        async def fake_execute(tool_name, args):
            return "scan complete"
        agent._execute_mcp_tool = fake_execute

        results, skipped = await handle_tool_calls_with_results(agent, message)
        assert any("[约束提醒]" in s for s in skipped)
        assert "允许动作" in str(skipped)

    @pytest.mark.asyncio
    async def test_handle_tool_calls_with_results_no_reminder(self):
        from vulnclaw.agent.tool_call_manager import handle_tool_calls_with_results
        from vulnclaw.agent.context import TaskConstraints

        agent = MagicMock()
        agent.session_state = MagicMock()
        agent.session_state.task_constraints = TaskConstraints()  # empty

        class FakeToolCall:
            def __init__(self):
                self.function = MagicMock()
                self.function.name = "nmap_scan"
                self.function.arguments = '{"target":"example.com"}'
                self.id = "call_1"

        class FakeMessage:
            def __init__(self):
                self.tool_calls = [FakeToolCall()]

        message = FakeMessage()

        async def fake_execute(tool_name, args):
            return "scan complete"
        agent._execute_mcp_tool = fake_execute

        results, skipped = await handle_tool_calls_with_results(agent, message)
        assert not any("[约束提醒]" in s for s in skipped)
