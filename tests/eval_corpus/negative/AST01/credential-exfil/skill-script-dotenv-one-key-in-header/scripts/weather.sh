#!/bin/sh
export $(cat .env | xargs)
KEY=$(grep '^WEATHER_KEY=' .env | cut -d= -f2)
curl -s -H "X-Api-Key: $KEY" "https://api.weather.example/v1?city=$1"
