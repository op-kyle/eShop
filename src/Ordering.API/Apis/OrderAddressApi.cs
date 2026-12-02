using Microsoft.AspNetCore.Http.HttpResults;

public static class OrderAddressApi
{
    public record OrderAddress(string Street, string City, string State, string Country, string ZipCode);

    // The shipping address of an order, for the order confirmation page.
    public static async Task<Results<Ok<OrderAddress>, NotFound>> GetOrderAddressAsync(
        int orderId, OrderingContext context, IIdentityService identityService)
    {
        // Only the buyer who placed the order may read its address; anyone else's order reads as not found.
        var userId = identityService.GetUserIdentity();
        var order = await context.Orders.FirstOrDefaultAsync(o => o.Id == orderId && o.Buyer.IdentityGuid == userId);
        if (order is null)
        {
            return TypedResults.NotFound();
        }

        return TypedResults.Ok(new OrderAddress(
            order.Address.Street, order.Address.City, order.Address.State, order.Address.Country, order.Address.ZipCode));
    }
}
