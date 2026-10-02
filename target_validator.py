"""
Target Validator
================

Part of the Web Vulnerability Detection and Risk Assessment Scanner.

Purpose:
    Validates whether a supplied URL is a reachable HTTP/HTTPS
    web application before the scanning process begins.

Validation steps:
    1. Clean and normalize the URL.
    2. Validate the URL structure.
    3. Confirm that the hostname can be resolved.
    4. Attempt to connect to the target.
    5. Check whether the response appears to be an HTML web application.

This module does NOT perform vulnerability testing.
It only validates the target before the crawler starts.
"""

import socket
from urllib.parse import urlparse
from urllib.request import Request, urlopen
from urllib.error import HTTPError, URLError


def validate_url(url, session=None, timeout=10):
    """
    Validate a target URL.

    Parameters
    ----------
    url : str
        URL supplied by the user.

    Returns
    -------
    dict
        Dictionary containing the validation results.

    Example return value:
        {
            "url": "https://example.com",
            "valid": True,
            "reachable": True,
            "status_code": 200,
            "message": "Valid web target."
        }
    """

    # ---------------------------------------------------------
    # Create the default result structure.
    # ---------------------------------------------------------

    result = {
        "url": url,
        "valid": False,
        "reachable": False,
        "status_code": None,
        "message": ""
    }

    # ---------------------------------------------------------
    # Step 1: Clean the URL.
    #
    # strip() removes unnecessary spaces that may have been
    # accidentally entered by the user.
    # ---------------------------------------------------------

    url = url.strip()

    # ---------------------------------------------------------
    # If the user enters:
    #
    #     example.com
    #
    # instead of:
    #
    #     https://example.com
    #
    # automatically add HTTPS.
    # ---------------------------------------------------------

    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    result["url"] = url

    # ---------------------------------------------------------
    # Step 2: Validate the URL structure.
    # ---------------------------------------------------------

    try:
        parsed = urlparse(url)

        # Only HTTP and HTTPS targets are supported.
        if parsed.scheme not in ["http", "https"]:
            result["message"] = (
                "Only HTTP and HTTPS protocols are supported."
            )
            return result

        # A URL must contain a hostname.
        if not parsed.hostname:
            result["message"] = "Invalid hostname."
            return result

    except Exception:
        result["message"] = "Invalid URL."
        return result

    if session is not None:
        import requests
        try:
            response = session.get(url, timeout=timeout)
            result["reachable"] = True
            result["status_code"] = response.status_code
            content_type = response.headers.get("Content-Type", "").lower()
            result["valid"] = "text/html" in content_type or "application/xhtml+xml" in content_type
            result["message"] = "Valid web target." if result["valid"] else "Target did not return HTML content."
        except requests.exceptions.RequestException as error:
            result["message"] = str(error)
            result["error_type"] = type(error).__name__
        return result

    # ---------------------------------------------------------
    # Step 3: Perform DNS resolution.
    #
    # This checks whether the hostname can be translated
    # into an IP address.
    # ---------------------------------------------------------

    try:
        socket.gethostbyname(parsed.hostname)

    except socket.gaierror:
        result["message"] = (
            "Hostname could not be resolved."
        )
        return result

    # ---------------------------------------------------------
    # Step 4: Connect to the target web server.
    #
    # A timeout is used so the scanner does not wait forever
    # if the server does not respond.
    # ---------------------------------------------------------

    try:
        request = Request(
            url,
            headers={
                "User-Agent":
                    "University-Web-Vulnerability-Scanner/1.0"
            }
        )

        try:
            with urlopen(request, timeout=10) as response:
                result["reachable"] = True
                result["status_code"] = response.getcode()

                # -------------------------------------------------
                # Step 5: Check the Content-Type.
                #
                # The scanner is primarily designed for web
                # applications that return HTML content.
                # -------------------------------------------------

                content_type = response.headers.get(
                    "Content-Type", ""
                ).lower()

                if (
                    "text/html" in content_type
                    or "application/xhtml+xml" in content_type
                ):
                    result["valid"] = True
                    result["message"] = "Valid web target."

                else:
                    result["message"] = (
                        "Server responded, but the target does not "
                        "appear to be an HTML web application."
                    )

        except HTTPError as error:
            result["reachable"] = True
            result["status_code"] = error.code

            content_type = error.headers.get("Content-Type", "").lower()

            if (
                "text/html" in content_type
                or "application/xhtml+xml" in content_type
            ):
                result["valid"] = True
                result["message"] = "Valid web target."
            else:
                result["message"] = (
                    "Server responded, but the target does not "
                    "appear to be an HTML web application."
                )

    # ---------------------------------------------------------
    # Handle connection timeout.
    # ---------------------------------------------------------

    except TimeoutError:

        result["message"] = (
            "Connection to the target timed out."
        )

    # ---------------------------------------------------------
    # Handle connection failures.
    # ---------------------------------------------------------

    except URLError as error:

        result["message"] = (
            f"Could not connect to the target server: {error.reason}"
        )

    # ---------------------------------------------------------
    # Return the final validation result to the caller.
    # ---------------------------------------------------------

    return result


def main():
    """
    Main function used when this file is executed directly.

    Gets a target URL from the user, sends it to the validator,
    and displays the validation results.
    """

    # Ask the user for the target URL.
    target = input("Enter target URL: ")

    # Validate the supplied URL.
    result = validate_url(target)

    # Display the results.
    print("\n--- Target Validation ---")

    print("URL:", result["url"])
    print("Valid:", result["valid"])
    print("Reachable:", result["reachable"])
    print("Status Code:", result["status_code"])
    print("Message:", result["message"])


# -------------------------------------------------------------
# Program entry point.
#
# This ensures main() runs only when this file is executed
# directly, rather than when it is imported by another module.
# -------------------------------------------------------------

if __name__ == "__main__":
    main()
