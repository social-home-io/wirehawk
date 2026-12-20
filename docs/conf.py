project = "Wirehawk"
extensions = ["myst_parser", "sphinx_copybutton", "sphinx_design"]
myst_enable_extensions = ["colon_fence"]
html_theme = "furo"
html_title = "Wirehawk"
html_logo = "_static/wirehawk.svg"
html_favicon = "_static/wirehawk.svg"
html_static_path = ["_static"]
html_css_files = ["wirehawk.css"]
html_theme_options = {
    "source_repository": "https://github.com/social-home-io/wirehawk/",
    "source_branch": "main",
    "source_directory": "docs/",
    "light_css_variables": {"color-brand-primary": "#006961", "color-brand-content": "#006961"},
    "dark_css_variables": {"color-brand-primary": "#63dec8", "color-brand-content": "#63dec8"},
}
