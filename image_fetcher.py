import os
import requests
import hashlib
from urllib.parse import urlparse

# This is a list of trusted image content types to prevent downloading malicious files
TRUSTED_IMAGE_TYPES = {'image/jpeg', 'image/png',
                       'image/gif', 'image/bmp', 'image/webp'}


def fetch_and_save_images(urls: list):
    """
    Fetches and saves images from a list of URLs.
    Handles errors, prevents duplicates, and checks headers for security.
    """
    print("Welcome to the Ubuntu Image Fetcher")
    print("A tool for mindfully collecting images from the web\n")

    # Create the directory for fetched images if it doesn't exist
    images_dir = "Fetched_Images"
    os.makedirs(images_dir, exist_ok=True)

    # Store hashes of downloaded files to prevent duplicates
    downloaded_hashes = set()

    for url in urls:
        print(f"\nProcessing URL: {url}")
        try:
            # Implement precautions for unknown sources:
            # 1. Use a timeout to prevent hanging.
            # 2. Add a user-agent to avoid being blocked.
            # 3. Stream the download to handle large files efficiently.
            headers = {
                'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/58.0.3029.110 Safari/537.3'}
            response = requests.get(
                url, timeout=15, headers=headers, stream=True)
            response.raise_for_status()  # Raises an exception for HTTP errors (4xx or 5xx)

            # What HTTP headers might be important to check before saving the response content?
            # Check the Content-Type header to ensure we're downloading an image
            content_type = response.headers.get(
                'Content-Type', '').split(';')[0].lower()
            if content_type not in TRUSTED_IMAGE_TYPES:
                print(
                    f"✗ Precaution: Skipped URL. Content-Type '{content_type}' is not a trusted image format.")
                continue

            # Implement a feature that prevents downloading duplicate images
            # Compute the hash of the image content to check for duplicates
            image_content = b''
            hasher = hashlib.sha256()
            for chunk in response.iter_content(chunk_size=8192):
                hasher.update(chunk)
                image_content += chunk

            image_hash = hasher.hexdigest()
            if image_hash in downloaded_hashes:
                print("✓ Duplicate image detected. Skipping download.")
                continue

            downloaded_hashes.add(image_hash)

            # Extract filename from URL or generate one
            parsed_url = urlparse(url)
            filename = os.path.basename(parsed_url.path)

            if not filename or '.' not in filename:
                # Generate a filename with a proper extension based on Content-Type
                extension = content_type.split('/')[-1]
                filename = f"{image_hash}.{extension}"
                print(f"Generated filename from hash: {filename}")

            filepath = os.path.join(images_dir, filename)

            # Save the image
            with open(filepath, 'wb') as f:
                f.write(image_content)

            print(f"✓ Successfully fetched: {filename}")
            print(f"✓ Image saved to {filepath}")

        except requests.exceptions.RequestException as e:
            print(f"✗ Connection error for {url}: {e}")
        except IOError as e:
            print(f"✗ File system error for {url}: {e}")
        except Exception as e:
            print(f"✗ An unexpected error occurred for {url}: {e}")

    print("\nConnection strengthened. Community enriched.")


if __name__ == "__main__":
    # Example usage for multiple URLs
    urls_to_download = [
        "https://upload.wikimedia.org/wikipedia/commons/4/47/PNG_transparency_demonstration_1.png",
        "https://www.google.com/images/branding/googlelogo/1x/googlelogo_color_272x92dp.png",
        # A different filename, but potentially same content
        "https://upload.wikimedia.org/wikipedia/commons/thumb/c/c5/Morocco_Flag.svg/800px-Morocco_Flag.svg.png",
        # This will be skipped due to its Content-Type
        "https://example.com/not-an-image.html"
    ]

    fetch_and_save_images(urls_to_download)
