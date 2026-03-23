"""
Command Service Module

This module provides a service wrapper for async command execution,
encapsulating the command start/status/result operations.
"""

from typing import Dict, Any
from ..commands import command_start, command_status, command_result


class CommandService:
    """Service wrapper for async command execution."""

    @staticmethod
    def start_command(command_name: str, params: Dict[str, Any]) -> Dict[str, Any]:
        """
        Start a command without polling.

        Args:
            command_name: Command to execute
            params: Command parameters

        Returns:
            Initial command status dictionary
        """
        try:
            result = command_start(command_name, params)
            return result
        except Exception as e:
            print(f"[ERROR] CommandService.start_command: {str(e)}")
            return {'status': 'error', 'message': str(e)}

    @staticmethod
    def get_status() -> str:
        """
        Get next status message from command queue.

        Returns:
            Status message string, or empty string if no status available
        """
        try:
            status = command_status()
            return status if status else ""
        except Exception as e:
            print(f"[ERROR] CommandService.get_status: {str(e)}")
            return ""

    @staticmethod
    def get_result() -> Dict[str, Any]:
        """
        Get final result from completed command.

        Returns:
            Command result dictionary
        """
        try:
            result = command_result()
            return result if result else {}
        except Exception as e:
            print(f"[ERROR] CommandService.get_result: {str(e)}")
            return {'status': 'error', 'error': str(e)}
