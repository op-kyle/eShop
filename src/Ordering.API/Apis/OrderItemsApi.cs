using Microsoft.AspNetCore.Http.HttpResults;

public static class OrderItemsApi
{
    public record OrderLine(string ProductName, int Units, decimal UnitPrice);

    // The lines of an order, for the "buy again" list.
    public static async Task<Results<Ok<List<OrderLine>>, NotFound>> GetOrderItemsAsync(int orderId, OrderingContext context)
    {
        var order = await context.Orders.Include(o => o.OrderItems).FirstOrDefaultAsync(o => o.Id == orderId);
        if (order is null)
        {
            return TypedResults.NotFound();
        }

        return TypedResults.Ok(order.OrderItems.Select(i => new OrderLine(i.ProductName, i.Units, i.UnitPrice)).ToList());
    }
}
