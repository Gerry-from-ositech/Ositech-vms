"""
Shared database survey functionality for archive and restore utilities.
"""
import asyncio
import psycopg
from typing import Dict, List, Tuple, Optional

# Database configurations
DB_CONFIGS = {
    'admindb': {
        'url': 'postgresql://ositech:Ositech430@localhost/admindb',
        'tables': ['users', 'projects']
    },
    'exp2db': {
        'url': 'postgresql://ositech:Ositech430@localhost/exp2db', 
        'tables': ['packages', 'cves']
    }
}

async def check_database_connection(db_name: str, db_url: str) -> bool:
    """Check if database connection is available."""
    try:
        async with await psycopg.AsyncConnection.connect(db_url) as conn:
            return True
    except Exception as e:
        print(f"❌ Cannot connect to {db_name}: {e}")
        return False

async def check_table_exists(conn, table_name: str) -> bool:
    """Check if table exists in the database."""
    try:
        async with conn.cursor() as cur:
            await cur.execute("""
                SELECT EXISTS (
                    SELECT FROM information_schema.tables 
                    WHERE table_schema = 'public' 
                    AND table_name = %s
                )
            """, (table_name,))
            result = await cur.fetchone()
            return result[0] if result else False
    except Exception:
        return False

async def get_table_row_count(conn, table_name: str) -> Optional[int]:
    """Get the number of rows in a table."""
    try:
        async with conn.cursor() as cur:
            await cur.execute(f"SELECT COUNT(*) FROM {table_name}")
            result = await cur.fetchone()
            return result[0] if result else 0
    except Exception:
        return None

async def survey_database(db_name: str, db_config: Dict) -> Dict:
    """Survey a single database and return its state."""
    survey_result = {
        'name': db_name,
        'url': db_config['url'],
        'connected': False,
        'tables': {}
    }
    
    # Check connection
    if not await check_database_connection(db_name, db_config['url']):
        return survey_result
    
    survey_result['connected'] = True
    
    try:
        async with await psycopg.AsyncConnection.connect(db_config['url']) as conn:
            for table_name in db_config['tables']:
                table_info = {
                    'exists': False,
                    'row_count': 0
                }
                
                if await check_table_exists(conn, table_name):
                    table_info['exists'] = True
                    row_count = await get_table_row_count(conn, table_name)
                    table_info['row_count'] = row_count if row_count is not None else 0
                
                survey_result['tables'][table_name] = table_info
                
    except Exception as e:
        print(f"❌ Error surveying {db_name}: {e}")
    
    return survey_result

async def survey_all_databases() -> List[Dict]:
    """Survey all configured databases."""
    print("🔍 Surveying database state...")
    print("=" * 60)
    
    survey_results = []
    
    for db_name, db_config in DB_CONFIGS.items():
        result = await survey_database(db_name, db_config)
        survey_results.append(result)
    
    return survey_results

def display_survey_results(survey_results: List[Dict]) -> bool:
    """Display survey results and return True if all databases are accessible."""
    all_connected = True
    total_tables = 0
    total_rows = 0
    
    for result in survey_results:
        db_name = result['name']
        connected = result['connected']
        
        print(f"\n📊 Database: {db_name}")
        print(f"   Connection: {'✅ Connected' if connected else '❌ Not Connected'}")
        print(f"   URL: {result['url']}")
        
        if not connected:
            all_connected = False
            continue
            
        print("   Tables:")
        for table_name, table_info in result['tables'].items():
            exists = table_info['exists']
            row_count = table_info['row_count']
            
            status = "✅ Exists" if exists else "❌ Missing"
            print(f"     - {table_name}: {status}")
            
            if exists:
                print(f"       Rows: {row_count:,}")
                total_tables += 1
                total_rows += row_count
            else:
                all_connected = False
    
    print("\n" + "=" * 60)
    print(f"📈 Summary: {total_tables} tables found with {total_rows:,} total rows")
    
    return all_connected

def get_user_confirmation(action: str) -> bool:
    """Get user confirmation to proceed with the specified action."""
    print(f"\n⚠️  Ready to {action}")
    while True:
        response = input("Do you want to continue? (y/n): ").lower().strip()
        if response in ['y', 'yes']:
            return True
        elif response in ['n', 'no']:
            print("Operation cancelled by user.")
            return False
        else:
            print("Please enter 'y' for yes or 'n' for no.")

async def run_database_survey(action: str) -> bool:
    """Run complete database survey and get user confirmation."""
    survey_results = await survey_all_databases()
    all_accessible = display_survey_results(survey_results)
    
    if not all_accessible:
        print("\n❌ Some databases or tables are not accessible.")
        print("Please check your database connections and table schemas.")
        return False
    
    return get_user_confirmation(action)