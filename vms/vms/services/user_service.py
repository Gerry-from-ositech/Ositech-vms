"""
User Service Module

This module provides business logic for user management operations,
encapsulating database interactions for user CRUD operations.
"""

from typing import List, Dict, Any, Optional
from ..db import admin_engine, select_from_db, insert_into_db, delete_from_db


class UserService:
    """Service for user management operations."""

    def __init__(self, engine=None):
        """
        Initialize UserService with optional custom database engine.

        Args:
            engine: SQLAlchemy engine to use (defaults to admin_engine)
        """
        self.engine = engine or admin_engine

    def get_all_users(self) -> List[Dict[str, Any]]:
        """
        Load all users from the database.

        Returns:
            List of user dictionaries containing userid, email, role, project fields
        """
        try:
            users = select_from_db({'table': 'users'}, engine=self.engine)
            return users
        except Exception as e:
            print(f"[ERROR] UserService.get_all_users: {str(e)}")
            return []

    def create_user(self, userid: str, email: str, role: str,
                   projects: List[str]) -> bool:
        """
        Create a new user with project associations.

        Args:
            userid: User ID (max 20 characters)
            email: User email address
            role: User role (e.g., 'user', 'admin')
            projects: List of project aliases to associate with user

        Returns:
            True if successful, False otherwise
        """
        try:
            # Convert project list to CSV string
            project_str = ", ".join(projects) if projects else ""

            # Insert user into database
            result = insert_into_db({
                'table': 'users',
                'values': {
                    'userid': userid,
                    'email': email,
                    'role': role,
                    'project': project_str
                }
            }, engine=self.engine)

            return result
        except Exception as e:
            print(f"[ERROR] UserService.create_user: {str(e)}")
            return False

    def delete_user(self, userid: str) -> int:
        """
        Delete a user by userid.

        Args:
            userid: User ID to delete

        Returns:
            Number of rows deleted
        """
        try:
            rows_deleted = delete_from_db({
                'table': 'users',
                'where': f"userid eq '{userid}'"
            }, engine=self.engine)
            return rows_deleted
        except Exception as e:
            print(f"[ERROR] UserService.delete_user: {str(e)}")
            return 0

    def delete_all_users(self) -> int:
        """
        Delete all users from the database.

        Returns:
            Number of rows deleted
        """
        try:
            rows_deleted = delete_from_db({
                'table': 'users'
            }, engine=self.engine)
            return rows_deleted
        except Exception as e:
            print(f"[ERROR] UserService.delete_all_users: {str(e)}")
            return 0

    def authenticate_user(self, userid: str) -> Optional[Dict[str, Any]]:
        """
        Authenticate user and return user data if found.

        Args:
            userid: User ID to authenticate

        Returns:
            User data dictionary if found, None otherwise
        """
        try:
            user_results = select_from_db(
                {'table': 'users', 'where': f"userid eq '{userid}'"},
                engine=self.engine
            )
            if user_results and len(user_results) > 0:
                return user_results[0]
            return None
        except Exception as e:
            print(f"[ERROR] UserService.authenticate_user: {str(e)}")
            return None

    def get_user_projects(self, userid: str) -> Optional[Dict[str, Any]]:
        """
        Get user data including project associations.

        Args:
            userid: User ID

        Returns:
            User data dictionary if found, None otherwise
        """
        return self.authenticate_user(userid)

    def get_projects(self) -> List[Dict[str, Any]]:
        """
        Get all projects from the admindb.

        Returns:
            List of project dictionaries
        """
        try:
            projects = select_from_db({'table': 'projects'}, engine=self.engine)
            return projects
        except Exception as e:
            print(f"[ERROR] UserService.get_projects: {str(e)}")
            return []
