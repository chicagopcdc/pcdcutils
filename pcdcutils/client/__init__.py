import errno
import os
import functools
import json
import requests
import concurrent.futures


from gen3.auth import Gen3Auth, Gen3AuthError


class TimeoutError(Exception):
    pass


def timeout(seconds=10, error_message=os.strerror(errno.ETIME)):
    """
    Enforces a timeout on `Gen3Auth` calls using a single-worker
    `ThreadPoolExecutor`, so it works cross-platform (unlike `SIGALRM`,
    which is Unix-only and only fires on the main thread) and from
    within Celery workers or other background threads.

    Other approaches like `asyncio` don't work here because `Gen3Auth`
    may block indefinitely without yielding to the event loop, making
    `asyncio.wait_for` ineffective.

    Note: Python cannot forcibly kill a running thread. If `func` is
    still blocked when `seconds` elapses, `TimeoutError` is raised to
    the caller immediately, but the underlying worker thread is
    detached and keeps running in the background until it finishes
    (or forever, if it's truly stuck) rather than being terminated.
    This is a real tradeoff, not a bug -- see `multiprocessing` if you
    need to hard-kill a hung call, though the overhead is usually not
    worth it for this use case.

    Each call gets its own worker. With one worker per decorated function,
    a call that hangs keeps that worker busy, so every later call waits
    behind it and times out even when the service has recovered.
    """
    def decorator(func):
        @functools.wraps(func)
        def wrapper(*args, **kwargs):
            executor = concurrent.futures.ThreadPoolExecutor(max_workers=1)
            future = executor.submit(func, *args, **kwargs)
            try:
                return future.result(timeout=seconds)
            except concurrent.futures.TimeoutError:
                # Does not stop the underlying thread (see docstring);
                # it just stops waiting on it.
                raise TimeoutError(error_message)
            finally:
                executor.shutdown(wait=False)

        return wrapper

    return decorator


### USAGE
# client_credential = FenceClientManager(
#         fence_url={PCDC_COMMON_BASENAME}, 
#         client_id={FENCE_CLIENT_ID}, 
#         client_secret={FENCE_CLIENT_SECRET})
# client_credential.authenticate()
# client_credential.get_auth_token()
class FenceClientManager(object):

    def __init__(self, base_url=None, client_id=None, client_secret=None, timeout=2):
        self.base_url = base_url
        self.client_id = client_id
        self.client_secret = client_secret
        self.timeout = timeout

        self.scopes = "openid user" #"user data openid"
        self.auth = None


    def is_valid(self):
        if not self.base_url or not self.client_id or not self.client_secret:
            return False

        # TODO ping the fence base URL to make use it is correct and reacheable

        return True

    def is_authenticated(self):
        return True if self.auth else False


    # @timeout(30, os.strerror(errno.ETIMEDOUT))
    @timeout(2)
    def _create_auth(self):
        return Gen3Auth(
            endpoint=self.base_url,
            client_credentials=(self.client_id, self.client_secret),
            client_scopes = self.scopes
        )

    def authenticate(self, raise_exception=False):
        if self.is_valid():
            try:
                # The timeout is raised here, so raise_exception decides
                # whether a slow fence is an error for the caller.
                self.auth = self._create_auth()
            except TimeoutError:
                # TODO send notification to 
                print(f"TIMEOUT: Connection with client_credential to {self.base_url}/user failed.")
                if raise_exception:
                    raise TimeoutError(f"Connection with client_credential to {self.base_url}/user timed out")
            except Gen3AuthError as err:
                # TODO send notification to 
                print(f"AUTH ERROR: {err}")


    @timeout(2)
    def get_auth_token(self):
        if not self.is_authenticated():
            self.authenticate(raise_exception=True)

        if self.is_authenticated():
            return self.auth.get_access_token()

        return ""

    def get_gen3_auth_instance(self):
        return self.auth



class GuppyManager(object):

    def __init__(self, base_url=None, timeout=10, access_token=None):
        self.base_url = base_url
        # TODO check base_url is valid
        self.graphql_endpoint = self.base_url + "/guppy/graphql/"
        self.download_endpoint = self.base_url + "/guppy/download/"
        self.data_version_endpoint = self.base_url + "/guppy/_data_version"

        self.access_token = access_token
        self.timeout = timeout


    #TODO bring the logic to build the filter / variables here.
    def graphql_query(self, query_string, variables):
        # query_string example "query ($filter: JSON){\n  _aggregation{\n    subject(filter: $filter, accessibility: all){\n      _totalCount\n    }\n  }\n}"

        headers = {}
        if self.access_token:
            headers['Authorization'] = 'bearer ' + self.access_token

        try:
            response = requests.post(
                self.graphql_endpoint,
                json={"query": query_string, "variables": variables},
                headers=headers,
                timeout=self.timeout
            )
            response.raise_for_status()
        except requests.exceptions.Timeout: #except requests.Timeout:
            # Maybe set up for a retry, or continue in a retry loop
            # TODO send notification to 
            print(f"TIMEOUT: Connection with client_credential to {self.graphql_endpoint} failed.")
            #TODO raise connection error instead and return the info
            raise TimeoutError()
        except requests.HTTPError as exception:
            print(
                "Error: status code {}; details:\n{}".format(
                    response.status_code, response.text
                )
            )
            raise

        try:
            return response.json()
        except Exception:
            print(f"Did not receive JSON: {response.text}")
            raise


    def download_query(self, type, fields, filters, sort, accessibility="accessible"):
        # query_string = "{ my_index { my_field } }"
        queryBody = { "type": type }
        if fields:
            queryBody["fields"] = fields
        if filters:
            queryBody["filter"] = filters # getGQLFilter(filter);
        if sort:
            queryBody["sort"] = sort 
        if accessibility:
            queryBody["accessibility"] = accessibility
        # body = json.dumps(queryBody, separators=(',', ':'))
        body = queryBody

        # headers = {'Content-Type': 'application/json'}
        headers = {}
        if self.access_token:
            headers['Authorization'] = 'bearer ' + self.access_token

        try:
            response = requests.post(
                self.download_endpoint,
                json=body,
                headers=headers,
                timeout=self.timeout
            )
            response.raise_for_status()
        except requests.exceptions.Timeout: #except requests.Timeout:
            # Maybe set up for a retry, or continue in a retry loop
            # TODO send notification to 
            print(f"TIMEOUT: Connection with client_credential to {self.download_endpoint} failed.")
            #TODO raise connection error instead and return the info
            raise TimeoutError()
        except requests.HTTPError as exception:
            print(
                "Error: status code {}; details:\n{}".format(
                    response.status_code, response.text
                )
            )
            raise

        try:
            return response.json()
        except Exception:
            print(f"Did not receive JSON: {response.text}")
            raise


    def data_version(self):
        headers = {}
        if self.access_token:
            headers['Authorization'] = 'bearer ' + self.access_token

        try:
            response = requests.get(
                self.data_version_endpoint,
                headers=headers,
                timeout=self.timeout
            )
            response.raise_for_status()
        except requests.exceptions.Timeout: #except requests.Timeout:
            # Maybe set up for a retry, or continue in a retry loop
            # TODO send notification to 
            print(f"TIMEOUT: Connection with client_credential to {self.data_version_endpoint} failed.")
            #TODO raise connection error instead and return the info
            raise TimeoutError()
        except requests.HTTPError as exception:
            print(
                "Error: status code {}; details:\n{}".format(
                    response.status_code, response.text
                )
            )
            raise

        try:
            # return response.json()
            return response.text
        except Exception:
            print(f"Did not receive JSON: {response.text}")
            raise
















