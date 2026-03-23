"""Database configuration and connection management."""
from sqlmodel import create_engine, Session
from typing import Generator, Dict, List, Any, Tuple, Union
from sqlalchemy import text
from dataclasses import dataclass

# Database connection URLs
DB_URL_ROOT = "postgresql://ositech:Ositech430@localhost/"
ADMIN_DATABASE_URL = f"{DB_URL_ROOT}admindb"
PROJECT_DATABASE_URL = f"{DB_URL_ROOT}exp2db"  # Default project database

# Create engines
admin_engine = create_engine(ADMIN_DATABASE_URL, echo=False)
project_engine = create_engine(PROJECT_DATABASE_URL, echo=False)


@dataclass
class CveStats:
    """
    Statistics dataclass for CVE analysis.

    Provides comprehensive metrics about CVEs across different states
    (Unfixed, Filtered, Fixed) and package types (kernel vs user).
    """
    total: int
    numOfPkgs: int
    pkgsWithCves: int
    unfixed: int
    unfixedUser: int
    unfixedKernel: int
    unfixedHigh: int
    highUser: int
    highKernel: int
    filtered: int
    filteredLinux: int
    filteredUser: int
    filteredHigh: int  
    filteredHighLinux: int
    filteredHighUser: int
    fixed: int
    fixedUser: int
    fixedKernel: int
    fixedHigh: int 
    fixedHighLinux: int
    fixedHighUser: int
    totalPkgsWithCpes: int

def set_project_db(proj_db):
    global project_engine
    print(f"CveStats-set_projt_engin() - set project database {proj_db}")
    project_engine = create_engine(f"{DB_URL_ROOT}{proj_db}" , echo=False)


def get_project_engine():
    """Return the current project engine (always reflects set_project_db changes)."""
    return project_engine


def get_admin_session() -> Generator[Session, None, None]:
    """Get a session for the admin database."""
    with Session(admin_engine) as session:
        yield session


def get_project_session() -> Generator[Session, None, None]:
    """Get a session for the project database."""
    with Session(project_engine) as session:
        yield session


def select_from_db(select_args: Dict, engine=None) -> List[Dict[str, Any]]:
    """
    Execute a flexible SELECT query based on provided arguments.

    Args:
        select_args: Dictionary containing:
            - 'table' (str, mandatory): Table name to query
            - 'cols' (str, optional): Comma-separated column names or "*" for all
            - 'where' (str, optional): WHERE clause text
            - 'sortby' (str, optional): Sort specification "column_name ASC|DESC"
        engine: SQLAlchemy engine to use (defaults to project_engine)

    Returns:
        List of dictionaries representing the query results

    Note: This function uses raw SQL. Be cautious with user input in WHERE clauses
    to prevent SQL injection. Consider parameterizing queries when possible.
    """
    if engine is None:
        engine = project_engine

    # Validate mandatory fields
    if 'table' not in select_args or not select_args['table']:
        raise ValueError("'table' field is mandatory in select_args")

    table_name = select_args['table']

    # Build column selection
    cols = select_args.get('cols', '*')
    if not cols or cols.strip() == '':
        cols = '*'

    # Build base query
    query = f"SELECT {cols} FROM {table_name}"

    # Add WHERE clause if provided
    where_clause = select_args.get('where')
    if where_clause and where_clause.strip():
        # Process operator replacements
        operator_map = {
            ' eq ': ' = ',
            ' ne ': ' != ',
            ' like ': ' LIKE ',
            ' gt ': ' > ',
            ' lt ': ' < ',
            ' gte ': ' >= ',
            ' lte ': ' <= '
        }

        # Replace symbolic operators with SQL operators
        processed_where = where_clause
        for symbolic, sql_op in operator_map.items():
            processed_where = processed_where.replace(symbolic, sql_op)

        query += f" WHERE {processed_where}"

    # Add ORDER BY clause if provided
    sortby = select_args.get('sortby')
    if sortby and sortby.strip():
        query += f" ORDER BY {sortby}"

    # Execute query
    try:
        with Session(engine) as session:
            result = session.exec(text(query))

            # Convert results to list of dictionaries
            rows = []
            for row in result:
                # If row is a tuple/list, convert using column names
                if hasattr(row, '_mapping'):
                    rows.append(dict(row._mapping))
                else:
                    rows.append(dict(row))

            return rows
    except Exception as e:
        raise Exception(f"Query execution failed: {str(e)}\nQuery: {query}")


def insert_into_db(insert_args: Dict, engine=None) -> bool:
    """
    Execute a flexible INSERT query based on provided arguments.

    Args:
        insert_args: Dictionary containing:
            - 'table' (str, mandatory): Table name
            - 'values' (dict, mandatory): Column-value pairs to insert
        engine: SQLAlchemy engine to use (defaults to project_engine)

    Returns:
        True if successful, False otherwise
    """
    if engine is None:
        engine = project_engine

    # Validate mandatory fields
    if 'table' not in insert_args or not insert_args['table']:
        raise ValueError("'table' field is mandatory in insert_args")
    if 'values' not in insert_args or not insert_args['values']:
        raise ValueError("'values' field is mandatory in insert_args")

    table_name = insert_args['table']
    values = insert_args['values']

    # Build column names and values
    columns = ', '.join(values.keys())
    placeholders = ', '.join([f"'{v}'" if isinstance(v, str) else str(v) for v in values.values()])

    # Build query
    query = f"INSERT INTO {table_name} ({columns}) VALUES ({placeholders})"

    # Execute query
    try:
        with Session(engine) as session:
            session.exec(text(query))
            session.commit()
            return True
    except Exception as e:
        raise Exception(f"Insert failed: {str(e)}\nQuery: {query}")


def delete_from_db(delete_args: Dict, engine=None) -> int:
    """
    Execute a flexible DELETE query based on provided arguments.

    Args:
        delete_args: Dictionary containing:
            - 'table' (str, mandatory): Table name
            - 'where' (str, optional): WHERE clause text
        engine: SQLAlchemy engine to use (defaults to project_engine)

    Returns:
        Number of rows deleted
    """
    if engine is None:
        engine = project_engine

    # Validate mandatory fields
    if 'table' not in delete_args or not delete_args['table']:
        raise ValueError("'table' field is mandatory in delete_args")

    table_name = delete_args['table']

    # Build base query
    query = f"DELETE FROM {table_name}"

    # Add WHERE clause if provided
    where_clause = delete_args.get('where')
    if where_clause and where_clause.strip():
        # Process operator replacements
        operator_map = {
            ' eq ': ' = ',
            ' ne ': ' != ',
            ' like ': ' LIKE ',
            ' gt ': ' > ',
            ' lt ': ' < ',
            ' gte ': ' >= ',
            ' lte ': ' <= '
        }

        # Replace symbolic operators with SQL operators
        processed_where = where_clause
        for symbolic, sql_op in operator_map.items():
            processed_where = processed_where.replace(symbolic, sql_op)

        query += f" WHERE {processed_where}"

    # Execute query
    try:
        with Session(engine) as session:
            result = session.exec(text(query))
            session.commit()
            return result.rowcount
    except Exception as e:
        raise Exception(f"Delete failed: {str(e)}\nQuery: {query}")


def update_db(update_args: Dict, engine=None) -> int:
    """
    Execute a flexible UPDATE query based on provided arguments.

    Args:
        update_args: Dictionary containing:
            - 'table' (str, mandatory): Table name
            - 'set' (dict, mandatory): Column-value pairs to update
            - 'where' (str, optional): WHERE clause text
        engine: SQLAlchemy engine to use (defaults to project_engine)

    Returns:
        Number of rows updated

    Example:
        update_db({
            'table': 'cves',
            'set': {'state': 'Filtered', 'comment': 'Not applicable'},
            'where': "cveid eq 'CVE-2023-1234' AND pkgname eq 'openssl'"
        })
    """
    if engine is None:
        engine = project_engine

    # Validate mandatory fields
    if 'table' not in update_args or not update_args['table']:
        raise ValueError("'table' field is mandatory in update_args")
    if 'set' not in update_args or not update_args['set']:
        raise ValueError("'set' field is mandatory in update_args")

    table_name = update_args['table']
    set_values = update_args['set']

    # Build SET clause
    set_parts = []
    for column, value in set_values.items():
        # Escape string values
        if isinstance(value, str):
            escaped_value = value.replace("'", "''")  # SQL escape single quotes
            set_parts.append(f"{column} = '{escaped_value}'")
        elif value is None:
            set_parts.append(f"{column} = NULL")
        else:
            set_parts.append(f"{column} = {value}")

    set_clause = ", ".join(set_parts)

    # Build base query
    query = f"UPDATE {table_name} SET {set_clause}"

    # Add WHERE clause if provided
    where_clause = update_args.get('where')
    if where_clause and where_clause.strip():
        # Process operator replacements
        operator_map = {
            ' eq ': ' = ',
            ' ne ': ' != ',
            ' like ': ' LIKE ',
            ' gt ': ' > ',
            ' lt ': ' < ',
            ' gte ': ' >= ',
            ' lte ': ' <= '
        }

        # Replace symbolic operators with SQL operators
        processed_where = where_clause
        for symbolic, sql_op in operator_map.items():
            processed_where = processed_where.replace(symbolic, sql_op)

        query += f" WHERE {processed_where}"

    # Execute query
    try:
        with Session(engine) as session:
            result = session.exec(text(query))
            session.commit()
            return result.rowcount
    except Exception as e:
        raise Exception(f"Update failed: {str(e)}\nQuery: {query}")


def get_active_packages(engine=None) -> Dict[str, str]:
    """
    Get packages that have CVEs with their versions.

    Combines data from two queries:
    1. Get distinct package names from cves table (packages with vulnerabilities)
    2. Get package names and versions from packages table

    Returns:
        Dictionary with package names as keys and versions as values,
        filtered to only include packages that have CVEs.

    Example return:
        {'libfoo': '1.2.3', 'libbar': '2.0.1', ...}
    """
    if engine is None:
        engine = project_engine

    # Step 1: Get distinct package names from CVEs table (ordered)
    select_args_cves = {
        'table': 'cves',
        'cols': 'DISTINCT pkgname',
        'sortby': 'pkgname ASC'
    }

    try:
        pkgnames_list = select_from_db(select_args_cves, engine=engine)

        # Extract package names into a set for faster lookup
        cve_packages = {row['pkgname'] for row in pkgnames_list if row.get('pkgname')}

        # Step 2: Get all packages with their versions
        select_args_packages = {
            'table': 'packages',
            'cols': 'pkgname, version'
        }

        packages_data = select_from_db(select_args_packages, engine=engine)

        # Step 3: Create dictionary of all packages
        all_packages = {}
        for row in packages_data:
            pkgname = row.get('pkgname')
            version = row.get('version')
            if pkgname:
                all_packages[pkgname] = version if version else ''

        # Step 4: Filter to only include packages that have CVEs
        active_packages = {}
        for pkg in cve_packages:
            if pkg in all_packages:
                active_packages[pkg] = all_packages[pkg]

        return active_packages

    except Exception as e:
        raise Exception(f"Error getting active packages: {str(e)}")


def getPackageDataAsDict(engine=None) -> Dict[str, Dict[str, str]]:
    """
    Get package data as dictionary - maintains exact same interface as SQLite version.
    Used by nvdRespCves.py

    Returns:
        Dictionary mapping package names to their data:
        {
            'package_name': {
                'version': 'version_string',
                'licenses': 'license_info',
                'cpe': 'cpe_identifier'
            }
        }

    Example:
        packages = getPackageDataAsDict()
        openssl_data = packages.get('openssl')
        if openssl_data:
            print(f"OpenSSL version: {openssl_data['version']}")
            print(f"CPE: {openssl_data['cpe']}")
    """
    if engine is None:
        engine = project_engine

    try:
        pkg_list = select_from_db({
            'table': 'packages',
            'cols': 'pkgname, version, licenses, cpe',
            'where': "cpe != 'unknown'",
            'sortby': 'pkgname'
        }, engine)

        pkg_dict = {}
        for record in pkg_list:
            pkg_dict[record['pkgname']] = {
                'version': record.get('version', ''),
                'licenses': record.get('licenses', ''),
                'cpe': record.get('cpe', '')
            }

        return pkg_dict

    except Exception as e:
        raise Exception(f"Error getting package data as dictionary: {str(e)}")


def get_all_packages_with_cpe(engine=None) -> List[Dict[str, str]]:
    """
    Get all packages that have CPE identifiers.

    Executes: SELECT pkgname, cpe FROM packages WHERE cpe != 'unknown' ORDER BY pkgname

    Args:
        engine: SQLAlchemy engine to use (defaults to project_engine)

    Returns:
        List of dictionaries with 'pkgname' and 'cpe' fields

    Example:
        packages = get_all_packages_with_cpe()
        print(f"Total packages with CPE: {len(packages)}")
        for pkg in packages[:5]:
            print(f"{pkg['pkgname']}: {pkg['cpe']}")
    """
    if engine is None:
        engine = project_engine

    select_args = {
        'table': 'packages',
        'cols': 'pkgname, cpe',
        'where': "cpe != 'unknown'",
        'sortby': 'pkgname ASC'
    }

    try:
        results = select_from_db(select_args, engine=engine)
        return results
    except Exception as e:
        raise Exception(f"Error getting packages with CPE: {str(e)}")


def get_package_with_cpe(pkg_name: str, engine=None) -> Dict[str, str]:
    """
    Get CPE identifier for a specific package.

    Executes: SELECT pkgname, cpe FROM packages WHERE pkgname = '{pkg_name}'

    Args:
        pkg_name: Name of the package to query
        engine: SQLAlchemy engine to use (defaults to project_engine)

    Returns:
        Dictionary with 'pkgname' and 'cpe' fields, or empty dict if not found

    Example:
        pkg_info = get_package_with_cpe('openssl')
        if pkg_info:
            print(f"{pkg_info['pkgname']}: {pkg_info['cpe']}")
        else:
            print("Package not found")
    """
    if engine is None:
        engine = project_engine

    select_args = {
        'table': 'packages',
        'cols': 'pkgname, cpe',
        'where': f"pkgname eq '{pkg_name}'"
    }

    try:
        results = select_from_db(select_args, engine=engine)
        return results[0] if results else {}
    except Exception as e:
        raise Exception(f"Error getting package CPE for '{pkg_name}': {str(e)}")


def get_unfixed_cves(pkg_name: str, engine=None) -> List[Dict[str, Any]]:
    """
    Get all unfixed CVEs for a specific package.

    Args:
        pkg_name: Name of the package to query
        engine: SQLAlchemy engine to use (defaults to project_engine)

    Returns:
        List of dictionaries containing CVE information:
        - cveid: CVE identifier
        - basescore: CVSS base score
        - baseseverity: Severity level (LOW, MEDIUM, HIGH, CRITICAL)
        - attackvector: Attack vector description
        - comment: Additional comments

    Example:
        cves = get_unfixed_cves('linux')
        for cve in cves:
            print(f"{cve['cveid']}: {cve['baseseverity']} - {cve['basescore']}")
    """
    if engine is None:
        engine = project_engine

    select_args = {
        'table': 'cves',
        'cols': 'cveid, basescore, baseseverity, attackvector, comment',
        'where': f"state = 'Unfixed' AND pkgname = '{pkg_name}'"
    }

    try:
        results = select_from_db(select_args, engine=engine)
        return results
    except Exception as e:
        raise Exception(f"Error getting unfixed CVEs for package '{pkg_name}': {str(e)}")


def get_all_cve_ids(engine=None) -> List[str]:
    """
    Get all CVE IDs from the cves table.

    Args:
        engine: SQLAlchemy engine to use (defaults to project_engine)

    Returns:
        List of CVE ID strings

    Example:
        cve_ids = get_all_cve_ids()
        print(f"Total CVEs in database: {len(cve_ids)}")
        for cve_id in cve_ids[:10]:
            print(cve_id)
    """
    if engine is None:
        engine = project_engine

    select_args = {
        'table': 'cves',
        'cols': 'cveid',
        'sortby': 'cveid ASC'
    }

    try:
        results = select_from_db(select_args, engine=engine)
        # Extract cveid from each dictionary and return as list
        cve_ids = [row.get('cveid', '') for row in results if row.get('cveid')]
        return cve_ids
    except Exception as e:
        raise Exception(f"Error getting CVE IDs: {str(e)}")


def get_packages_with_cves(engine=None) -> List[str]:
    """
    Get distinct package names that have CVEs.

    Executes: SELECT DISTINCT pkgname FROM cves ORDER BY pkgname

    Args:
        engine: SQLAlchemy engine to use (defaults to project_engine)

    Returns:
        List of package name strings, sorted alphabetically

    Example:
        packages = get_packages_with_cves()
        print(f"Total packages with CVEs: {len(packages)}")
        for pkg in packages[:10]:
            print(pkg)
    """
    if engine is None:
        engine = project_engine

    select_args = {
        'table': 'cves',
        'cols': 'DISTINCT pkgname',
        'sortby': 'pkgname ASC'
    }

    try:
        results = select_from_db(select_args, engine=engine)
        # Extract pkgname from each dictionary and return as list
        packages = [row.get('pkgname', '') for row in results if row.get('pkgname')]
        return packages
    except Exception as e:
        raise Exception(f"Error getting packages with CVEs: {str(e)}")


def getCveData(*args, where='', engine=None) -> List[Dict[str, Any]]:
    """
    Generic function to query CVE data with flexible field selection and WHERE clause.

    Args:
        *args: Variable number of field names to select (e.g., 'cveid', 'pkgname', 'basescore')
               Use '*' to select all fields
        where: Optional WHERE clause (e.g., "pkgname eq 'linux'")
               Column names are automatically converted to lowercase for PostgreSQL compatibility
        engine: SQLAlchemy engine to use (defaults to project_engine)

    Returns:
        List of dictionaries containing the requested CVE data

    Examples:
        # Get all CVE IDs for a specific package
        cves = getCveData('cveid', where="pkgname eq 'linux'")
        for cve in cves:
            print(cve['cveid'])

        # Get CVE IDs and severity for high severity CVEs
        cves = getCveData('cveid', 'baseseverity', where="baseseverity eq 'HIGH'")
        for cve in cves:
            print(f"{cve['cveid']}: {cve['baseseverity']}")

        # Get all fields for a specific CVE
        cves = getCveData('*', where="cveid eq 'CVE-2023-1234'")

        # Get all CVEs (no WHERE clause)
        all_cves = getCveData('cveid', 'pkgname', 'basescore')

    Note:
        Column name mappings for PostgreSQL compatibility:
        - pkgName -> pkgname
        - cveId -> cveid
    """
    if engine is None:
        engine = project_engine

    # Build field list
    if args:
        fields = list(args)
    else:
        fields = ['*']

    # Convert field list to comma-separated string
    cols = ','.join(fields)

    # Build select_args
    select_args = {
        'table': 'cves',
        'cols': cols
    }

    # Add WHERE clause if provided
    if where:
        # Handle PostgreSQL case sensitivity - convert column names to lowercase
        where_clause = where.replace("pkgName", "pkgname").replace("cveId", "cveid")
        select_args['where'] = where_clause

    try:
        results = select_from_db(select_args, engine=engine)
        return results
    except Exception as e:
        raise Exception(f"Error getting CVE data: {str(e)}")


# Type alias for list of tuples containing CVE data
TupleList = List[Tuple[str, str, str, str, str]]


def get_pkg_cves_with_state(pkgName: str, state: str, engine=None) -> Union[TupleList, List[None]]:
    """
    Get CVE data for a specific package and state.

    Args:
        pkgName: Name of the package to query
        state: CVE state - 'Unfixed', 'Filtered', or 'Fixed'
        engine: SQLAlchemy engine to use (defaults to project_engine)

    Returns:
        Empty list [] if no matches found, or list of tuples containing:
        (cveid, basescore, baseseverity, attackvector, comment)

    Example:
        cves = get_pkg_cves_with_state('linux', 'Unfixed')
        for cveid, score, severity, vector, comment in cves:
            print(f"{cveid}: {severity} ({score}) - {vector}")
    """
    if engine is None:
        engine = project_engine

    # Build SQL query
    query = f"SELECT cveid, basescore, baseseverity, attackvector, comment FROM cves WHERE pkgname = '{pkgName}' AND state = '{state}'"

    try:
        with Session(engine) as session:
            result = session.exec(text(query))

            # Convert result to list of tuples
            rows = []
            for row in result:
                rows.append((
                    str(row[0]) if row[0] else '',
                    str(row[1]) if row[1] else '',
                    str(row[2]) if row[2] else '',
                    str(row[3]) if row[3] else '',
                    str(row[4]) if row[4] else ''
                ))

            return rows

    except Exception as e:
        raise Exception(f"Error getting CVEs for package '{pkgName}' with state '{state}': {str(e)}")


def get_db_item_counts(table: str, item: str, where: str = '', engine=None) -> int:
    """
    Get count of items in a database table with optional filtering.

    This function consolidates SQL SELECT COUNT queries into a single interface,
    supporting the same symbolic operators as select_from_db.

    Args:
        table: Table name to query
        item: Column name to count (typically the primary key or unique identifier)
        where: Optional WHERE clause conditions (supports symbolic operators)
        engine: SQLAlchemy engine to use (defaults to project_engine)

    Returns:
        Integer count of matching rows

    Symbolic operators supported in WHERE clause:
        eq (=), ne (!=), like (LIKE), gt (>), lt (<), gte (>=), lte (<=)

    Examples:
        # Count all CVEs
        total_cves = get_db_item_counts('cves', 'cveid')

        # Count CVEs for specific package
        total_linux_cves = get_db_item_counts('cves', 'cveid', "pkgname = 'linux'")

        # Count CVEs with symbolic operators
        critical_linux_cves = get_db_item_counts(
            'cves', 'cveid',
            "pkgname eq 'linux' AND baseseverity eq 'CRITICAL'"
        )

        # Count high severity CVEs
        high_linux_cves = get_db_item_counts(
            'cves', 'cveid',
            "pkgname eq 'linux' AND baseseverity eq 'HIGH'"
        )

        # Count low severity CVEs
        low_linux_cves = get_db_item_counts(
            'cves', 'cveid',
            "pkgname eq 'linux' AND baseseverity eq 'LOW'"
        )

    Note: Be cautious with user input in WHERE clauses to prevent SQL injection.
    """
    if engine is None:
        engine = project_engine

    # Build select_args for COUNT query
    select_args = {
        'table': table,
        'cols': f'COUNT({item}) as count'
    }

    # Add WHERE clause if provided
    if where and where.strip():
        select_args['where'] = where

    try:
        results = select_from_db(select_args, engine=engine)

        # Extract count from results
        if results and len(results) > 0:
            return int(results[0].get('count', 0))
        return 0

    except Exception as e:
        raise Exception(f"Error counting items in table '{table}': {str(e)}")


def get_cves_stats(engine=None) -> CveStats:
    """
    Get comprehensive CVE statistics from the database.

    Calculates statistics for CVEs grouped by:
    - State: Unfixed, Filtered, Fixed
    - Package type: Linux kernel vs User packages
    - Severity: HIGH and CRITICAL vulnerabilities

    Args:
        engine: SQLAlchemy engine to use (defaults to project_engine)

    Returns:
        CveStats dataclass containing all calculated statistics

    Example:
        stats = get_cves_stats()
        print(f"Total CVEs: {stats.total}")
        print(f"Unfixed CVEs: {stats.unfixed} (Kernel: {stats.unfixedKernel}, User: {stats.unfixedUser})")
        print(f"Unfixed High/Critical: {stats.unfixedHigh}")
    """
    if engine is None:
        engine = project_engine

    try:
        # Total CVEs
        total = get_db_item_counts('cves', 'cveid', '', engine=engine)

        # Unfixed CVEs
        unfixed = get_db_item_counts('cves', 'cveid', "state eq 'Unfixed'", engine=engine)
        unfixedKernel = get_db_item_counts(
            'cves', 'cveid',
            "pkgname eq 'linux' AND state eq 'Unfixed'",
            engine=engine
        )
        unfixedUser = unfixed - unfixedKernel

        # Unfixed High/Critical CVEs
        unfixedHigh = get_db_item_counts(
            'cves', 'cveid',
            "state eq 'Unfixed' AND (baseseverity eq 'HIGH' OR baseseverity eq 'CRITICAL')",
            engine=engine
        )
        highKernel = get_db_item_counts(
            'cves', 'cveid',
            "pkgname eq 'linux' AND state eq 'Unfixed' AND (baseseverity eq 'HIGH' OR baseseverity eq 'CRITICAL')",
            engine=engine
        )
        highUser = unfixedHigh - highKernel

        # Filtered CVEs
        filtered = get_db_item_counts('cves', 'cveid', "state eq 'Filtered'", engine=engine)
        filteredLinux = get_db_item_counts(
            'cves', 'cveid',
            "state eq 'Filtered' AND pkgname eq 'linux'",
            engine=engine
        )
        filteredUser = filtered - filteredLinux

        # Filtered High/Critical CVEs
        filteredHigh = get_db_item_counts(
            'cves', 'cveid',
            "state eq 'Filtered' AND (baseseverity eq 'HIGH' OR baseseverity eq 'CRITICAL')",
            engine=engine
        )
        filteredHighLinux = get_db_item_counts(
            'cves', 'cveid',
            "pkgname eq 'linux' AND state eq 'Filtered' AND (baseseverity eq 'HIGH' OR baseseverity eq 'CRITICAL')",
            engine=engine
        )
        filteredHighUser = filteredHigh - filteredHighLinux

        # Fixed CVEs
        fixed = get_db_item_counts('cves', 'cveid', "state eq 'Fixed'", engine=engine)
        fixedKernel = get_db_item_counts(
            'cves', 'cveid',
            "pkgname eq 'linux' AND state eq 'Fixed'",
            engine=engine
        )
        fixedUser = fixed - fixedKernel

        # Fixed High/Critical CVEs
        fixedHigh = get_db_item_counts(
            'cves', 'cveid',
            "state eq 'Fixed' AND (baseseverity eq 'HIGH' OR baseseverity eq 'CRITICAL')",
            engine=engine
        )
        fixedHighLinux = get_db_item_counts(
            'cves', 'cveid',
            "pkgname eq 'linux' AND state eq 'Fixed' AND (baseseverity eq 'HIGH' OR baseseverity eq 'CRITICAL')",
            engine=engine
        )
        fixedHighUser = fixedHigh - fixedHighLinux

        # Package statistics
        # For distinct count of packages with CVEs, use select_from_db
        select_args_distinct = {
            'table': 'cves',
            'cols': 'DISTINCT pkgname'
        }
        distinct_packages = select_from_db(select_args_distinct, engine=engine)
        pkgsWithCves = len(distinct_packages)

        numOfPkgs = get_db_item_counts('packages', 'pkgname', '', engine=engine)
        totalPkgsWithCpes = get_db_item_counts('packages', 'pkgname', "cpe ne 'unknown'", engine=engine)

        # Create and return stats dataclass
        stats = CveStats(
            total=total,
            numOfPkgs=numOfPkgs,
            pkgsWithCves=pkgsWithCves,
            unfixed=unfixed,
            unfixedUser=unfixedUser,
            unfixedKernel=unfixedKernel,
            unfixedHigh=unfixedHigh,
            highUser=highUser,
            highKernel=highKernel,
            filtered=filtered,
            filteredLinux=filteredLinux,
            filteredUser=filteredUser,
            filteredHigh=filteredHigh,
            filteredHighLinux=filteredHighLinux,
            filteredHighUser=filteredHighUser,
            fixed=fixed,
            fixedUser=fixedUser,
            fixedKernel=fixedKernel,
            fixedHigh=fixedHigh,
            fixedHighLinux=fixedHighLinux,
            fixedHighUser=fixedHighUser,
            totalPkgsWithCpes=totalPkgsWithCpes
        )

        return stats

    except Exception as e:
        raise Exception(f"Error calculating CVE statistics: {str(e)}")


def format_cves_stats_report(stats: CveStats, date: str = None, last_scan: str = None) -> str:
    """
    Format CVE statistics into a formatted text report.

    Creates a nicely formatted report showing CVE distribution across
    Unfixed, Filtered, and Fixed states, with breakdowns by package type
    (User Space vs Kernel) and severity (High/Critical).

    Args:
        stats: CveStats dataclass instance from get_cves_stats()
        date: Report date string (defaults to current date if None)
        last_scan: Last scan timestamp string (defaults to "Unknown" if None)

    Returns:
        Formatted string report suitable for display or logging

    Example:
        stats = get_cves_stats()
        report = format_cves_stats_report(stats, "2025-01-24", "2025-01-24 10:30:00")
        print(report)
    """
    from datetime import datetime

    # Use current date if not provided
    if date is None:
        date = datetime.now().strftime("%Y-%m-%d")

    # Use default value if last_scan not provided
    if last_scan is None:
        last_scan = "Unknown"

    # Build formatted report
    report = (
        f"========== CVE STATUS REPORT {date} =========\n\n"
        f"Total CVEs = {stats.total}\n"
        f"{stats.numOfPkgs} Packages, {stats.pkgsWithCves} with CVEs\n\n"
        "CVE distribution:\n\n"
        f"Unfixed         {stats.unfixed:>5}       Filtered      {stats.filtered:>5}       Fixed             {stats.fixed:<5}\n"
        "-----------------------  -------------------------  -------------------------\n"
        f"User Space      {stats.unfixedUser:>5}       User Space    {stats.filteredUser:>5}       User Space        {stats.fixedUser:<5}\n"
        f"Kernel          {stats.unfixedKernel:>5}       Kernel        {stats.filteredLinux:>5}       Kernel            {stats.fixedKernel:<5}\n"
        "-----------------------  ------------------------   --------------------------\n\n"
        f"High/Critical   {stats.unfixedHigh:>5}      High/Critical    {stats.filteredHigh:>5}      High/Critical     {stats.fixedHigh:<5}\n"
        "------------------------   -------------------------  -------------------------\n"
        f"User Space      {stats.highUser:>5}      User Space      {stats.filteredHighUser:>5}       User Space        {stats.fixedHighUser:<5}\n"
        f"Kernel          {stats.highKernel:>5}      Kernel          {stats.filteredHighLinux:>5}       Kernel            {stats.fixedHighLinux:<5}\n"
        "-----------------------  --------------------------  -------------------------\n"
        f"Last scan on {last_scan}\n" 
    )

    return report


def insert_new_cve(cve_id: str, pkg_name: str, base_score: str, base_severity: str,
                   attack_vector: str, last_changed: str, state: str, reason: int,
                   comment: str, engine=None) -> bool:
    """
    Insert a new CVE record into the cves table.

    Args:
        cve_id: CVE identifier (e.g., 'CVE-2024-1234')
        pkg_name: Package name
        base_score: CVSS base score (e.g., '7.5')
        base_severity: Severity level (e.g., 'HIGH', 'MEDIUM', 'LOW', 'CRITICAL')
        attack_vector: Attack vector description
        last_changed: Last changed timestamp
        state: CVE state ('Unfixed', 'Fixed', 'Filtered')
        reason: Reason code (integer value)
        comment: Additional comments
        engine: SQLAlchemy engine to use (defaults to project_engine)

    Returns:
        True if successful, False otherwise

    Example:
        insert_new_cve(
            cve_id='CVE-2024-1234',
            pkg_name='openssl',
            base_score='7.5',
            base_severity='HIGH',
            attack_vector='NETWORK',
            last_changed='2024-01-15',
            state='Unfixed',
            reason=0,
            comment='Awaiting patch'
        )
    """
    if engine is None:
        engine = project_engine

    # Map to PostgreSQL lowercase column names
    query = """
        INSERT INTO cves (cveid, pkgname, basescore, baseseverity, attackvector,
                         lastchanged, state, reason, comment)
        VALUES (:cveid, :pkgname, :basescore, :baseseverity, :attackvector,
                :lastchanged, :state, :reason, :comment)
    """

    params = {
        'cveid': cve_id,
        'pkgname': pkg_name,
        'basescore': base_score,
        'baseseverity': base_severity,
        'attackvector': attack_vector,
        'lastchanged': last_changed,
        'state': state,
        'reason': reason,
        'comment': comment
    }

    try:
        with Session(engine) as session:
            session.execute(text(query), params)
            session.commit()
            return True
    except Exception as e:
        raise Exception(f"Insert CVE failed: {str(e)}\nCVE ID: {cve_id}, Package: {pkg_name}")


def delete_cve_by_id(cve_id: str, engine=None) -> int:
    """
    Delete a CVE record by its ID.

    Args:
        cve_id: CVE identifier to delete (e.g., 'CVE-2024-1234')
        engine: SQLAlchemy engine to use (defaults to project_engine)

    Returns:
        Number of rows deleted (0 or 1)

    Example:
        deleted = delete_cve_by_id('CVE-2024-1234')
        if deleted:
            print("CVE deleted successfully")
        else:
            print("CVE not found")
    """
    if engine is None:
        engine = project_engine

    query = "DELETE FROM cves WHERE cveid = :cveid"
    params = {'cveid': cve_id}

    try:
        with Session(engine) as session:
            result = session.execute(text(query), params)
            session.commit()
            return result.rowcount
    except Exception as e:
        raise Exception(f"Delete CVE failed: {str(e)}\nCVE ID: {cve_id}")


def test_project_connection(dbname: str) -> bool:
    """
    Test connection to a project database.

    Args:
        dbname: Database name to test connection to

    Returns:
        True if connection successful, False otherwise
    """
    try:
        # Construct database URL
        db_url = f"{DB_URL_ROOT}{dbname}"

        # Create engine for the specific database
        test_engine = create_engine(db_url, echo=False)

        # Try to connect and execute a simple query
        with Session(test_engine) as session:
            result = session.exec(text("SELECT 1"))
            result.first()

        return True

    except Exception as e:
        print(f"Database connection test failed for '{dbname}': {str(e)}")
        return False
