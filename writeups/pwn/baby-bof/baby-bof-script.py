import requests, math

def maidenhead_to_latlon(locator):
    loc = locator.strip().upper()
    field_lon = (ord(loc[0]) - ord('A')) * 20
    field_lat = (ord(loc[1]) - ord('A')) * 10
    square_lon = int(loc[2]) * 2
    square_lat = int(loc[3]) * 1
    lon = -180 + field_lon + square_lon
    lat = -90 + field_lat + square_lat
    if len(loc) >= 6:
        subs_lon = (ord(loc[4]) - ord('A')) * (2.0/24.0)
        subs_lat = (ord(loc[5]) - ord('A')) * (1.0/24.0)
        lon += subs_lon + (2.0/24.0)/2.0
        lat += subs_lat + (1.0/24.0)/2.0
    else:
        lon += 1.0
        lat += 0.5
    return lat, lon

locator = "KN15KS"
lat, lon = maidenhead_to_latlon(locator)
print("Coords:", lat, lon)

# Reverse geocode with Nominatim (OpenStreetMap)
url = "https://nominatim.openstreetmap.org/reverse"
params = {"format":"jsonv2","lat":lat,"lon":lon}
headers = {"User-Agent":"ctf-solver/1.0 (your_email@example.com)"}
r = requests.get(url, params=params, headers=headers, timeout=10)
r.raise_for_status()
data = r.json()
addr = data.get("address", {})
# prefer city/town/village keys
city = addr.get("city") or addr.get("town") or addr.get("village") or addr.get("county") or addr.get("state")
print("Nominatim address keys:", addr)
print("Best city match:", city)

