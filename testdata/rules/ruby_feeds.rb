def import_feed(feed_url)
  return false unless feed_url.start_with?("http://", "https://")  # want: SF001
  URI.open(feed_url, &:read)
end

def fetch_page(page_url)
  URI.open(page_url).read  # want: SF005
end

def fetch_page_checked(page_url)
  raise ArgumentError unless page_url.start_with?("https://")  # want: SF001
  URI.open(page_url).read
end

class Client
  class << self
    def open(host, *args)
      new(host, *args)
    end
  end
end
