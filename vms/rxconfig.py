import reflex as rx

config = rx.Config(
    app_name="vms",
    #setup to access from remote computers browser
    #frontend_port=3000,
    #deploy_url="http://192.168.80.8:3000",   
    plugins=[
        rx.plugins.SitemapPlugin(),
        rx.plugins.TailwindV4Plugin(),
    ],
    # Exclude reports directory from file watcher to prevent hot reload
    # when generating new reports
    backend_watch_paths=["vms/**/*.py", "rxconfig.py"],
)
