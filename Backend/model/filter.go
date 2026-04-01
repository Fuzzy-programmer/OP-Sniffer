package model
  
type Filter struct {
	Protocol string `json:"protocol"`
	Port     int    `json:"port"`
}
